package cn.isekai.keycloak.federation.ucenter;

import cn.isekai.keycloak.federation.ucenter.DbConnectionManager.UCenterVersion;
import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync.PhoneOwnership;
import cn.isekai.keycloak.federation.ucenter.PhoneNumberUtils.PhoneNumber;
import cn.isekai.keycloak.federation.ucenter.model.UserData;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialInputUpdater;
import org.keycloak.credential.CredentialInputValidator;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.*;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStorageProvider;
import org.keycloak.storage.user.ImportedUserValidation;
import org.keycloak.storage.user.UserLookupProvider;
import org.keycloak.storage.user.UserQueryProvider;
import org.keycloak.policy.PasswordPolicyManagerProvider;
import org.keycloak.policy.PolicyError;

import java.sql.*;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

public class UCenterFederationProvider implements UserStorageProvider,
        UserLookupProvider,
        UserQueryProvider,
        CredentialInputValidator,
        CredentialInputUpdater,
        ImportedUserValidation {
    private static final Logger logger = Logger.getLogger(UCenterFederationProvider.class);

    private static final String UCENTER_UID_ATTR = "ucenter-uid";
    // 查询失败日志的限频窗口：数据库故障时每个请求都会失败，逐条输出会刷屏
    private static final Duration LOG_THROTTLE_WINDOW = Duration.ofSeconds(60);
    // provider 每个会话新建一次，限频器必须是 static 才能跨请求生效；每类失败各用一个
    private static final ThrottledLog LOOKUP_FAILURE_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog PHONE_LOOKUP_FAILURE_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog PHONE_OWNER_FAILURE_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    // 导入用户校验每次按号码搜索都可能触发
    private static final ThrottledLog VALIDATION_FAILURE_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    // 以下 WARN 匿名请求即可反复触发（按号码 / 邮箱查找、即时迁移、按 uid 找回），同样限频
    private static final ThrottledLog PHONE_SHARED_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog EMAIL_SHARED_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog EMAIL_TAKEN_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog UID_SHARED_LOCALLY_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);

    // 复核时 ucenter-uid 已损坏的撤销原因：不输出属性原值。插件永远核实不了这样的归属，按「行已不存在」撤销
    static final String REVOKE_REASON_INVALID_UID = "ucenter-uid is not a valid UCenter uid";
    static final String REVOKE_REASON_UID_MISMATCH = "ucenter-uid does not match the uid of the UCenter row it selects";

    /**
     * 熔断窗口：导入用户校验读 UCenter 失败（含版本探测、号码归属查询失败）后，这段时间内不再为复核查 UCenter，
     * 直接按未验证处理，也不探测版本（只用已缓存的结果）。取连接与建连的超时都是 10 秒，
     * 连接建得起来但 UCenter 卡住时要等到读超时 30 秒；30 秒的窗口让每个节点、每个组件每 30 秒最多等满一次超时，
     * 列表类请求不会每个用户都等一次；UCenter 恢复后最迟 30 秒内恢复复核。
     */
    static final Duration CIRCUIT_OPEN_WINDOW = Duration.ofSeconds(30);
    // 按组件 ID 记录最近一次 UCenter 失败的时刻（System.nanoTime）；provider 每个会话新建一次，必须是 static
    private static final ConcurrentHashMap<String, Long> LAST_UCENTER_FAILURE = new ConcurrentHashMap<>();

    /**
     * 拿不到 UCenter 数据库连接。
     */
    private static final class ConnectionUnavailableException extends SQLException {
        ConnectionUnavailableException() {
            super("Failed to get database connection - connection is null");
        }
    }

    /**
     * 把结果集当前行映射为结果。
     */
    @FunctionalInterface
    private interface RowMapper<T> {
        T map(ResultSet rs) throws SQLException;
    }

    /**
     * 可查询的 members 列。SQL 中的列名只来自枚举常量，不再拼接外部传入的列名。
     */
    public enum LookupColumn {
        USERNAME("username"),
        EMAIL("email"),
        UID("uid");

        private final String column;

        LookupColumn(String column) {
            this.column = column;
        }

        public String getColumn() {
            return column;
        }
    }

    protected KeycloakSession session;
    protected ComponentModel model;
    protected UCenterConfig config;

    protected DbConnectionManager connectionManager;
    // 手机号同步规则；包内可替换其本地查询与 UCenter 归属查询，便于测试
    protected PhoneNumberSync phoneNumberSync;

    // 本会话的 UCenter 版本，第一次需要时才探测；探测失败也记下，同一请求里不再反复等待超时
    private UCenterVersion ucenterVersion;

    public UCenterFederationProvider(KeycloakSession session, ComponentModel model) {
        this.session = session;
        this.model = model;
        this.config = new UCenterConfig(model);

        this.connectionManager = DbConnectionManager.getInstance(config);
        // 标记已验证前用与按号码查找相同的精确查询确认号码在 UCenter 只属于本用户
        this.phoneNumberSync = new PhoneNumberSync(session, config, model.getId(), this::uniquePhoneOwnerUid);
        // 不在这里探测版本：Keycloak 每次缓存未命中加载联邦用户都会构造 provider，探测改到确实需要时
    }

    private Connection getConnection() {
        return connectionManager.getConnection();
    }

    /**
     * 本会话的 UCenter 版本，只在读号码、复核号码、写回密码时才探测。探测失败记入熔断。
     * 熔断期内不探测：只用已缓存的结果，没有就按 {@link UCenterVersion#UNKNOWN} 处理，
     * 这时不再记入熔断，否则熔断会被持续的请求一直续期。
     */
    private UCenterVersion ucenterVersion() {
        if (ucenterVersion == null) {
            if (isCircuitOpen()) {
                ucenterVersion = cachedUCenterVersion();
            } else {
                ucenterVersion = probeUCenterVersion();
                if (ucenterVersion == UCenterVersion.UNKNOWN) {
                    recordUCenterFailure();
                }
            }
            logger.debugf("UCenter version for this session: %s", ucenterVersion);
        }
        return ucenterVersion;
    }

    /**
     * 探测 UCenter 版本；包级可见，便于测试模拟探测结果。
     */
    UCenterVersion probeUCenterVersion() {
        return config.getUcenterVersion(connectionManager);
    }

    /**
     * 只取已经确定的 UCenter 版本，不探测；包级可见，便于测试模拟。
     */
    UCenterVersion cachedUCenterVersion() {
        return config.getCachedUcenterVersion(connectionManager);
    }

    /**
     * @return 是否确认为 UCenter 1.7.0+；探测失败时为 false
     */
    private boolean isUCenter170() {
        return ucenterVersion() == UCenterVersion.UCENTER_170;
    }

    private boolean isCircuitOpen() {
        Long failedAt = LAST_UCENTER_FAILURE.get(model.getId());
        return failedAt != null && System.nanoTime() - failedAt < CIRCUIT_OPEN_WINDOW.toNanos();
    }

    private void recordUCenterFailure() {
        LAST_UCENTER_FAILURE.put(model.getId(), System.nanoTime());
    }

    /**
     * 清空所有组件的熔断状态；包级可见，供测试隔离用例。
     */
    static void resetCircuitBreakers() {
        LAST_UCENTER_FAILURE.clear();
    }

    /**
     * 即时迁移因邮箱已被其他本地账户占用而跳过时记 WARN。匿名请求可反复触发，走限频；
     * {@link UserData} 在 model 包里，用不到包级可见的 {@link ThrottledLog}，所以经这里转一道。
     *
     * @param uid UCenter uid（来自 UCenter 行，纯数字）
     */
    public static void logEmailTakenLocally(String uid) {
        EMAIL_TAKEN_LOG.log(Logger.Level.WARN,
                "UCenter user uid " + uid + " not migrated: email is already used by another local user", null);
    }

    /**
     * 按 ucenter-uid 找回本地账号时，本组件有多个本地账号持有同一 uid，无法确定归属：不返回任何一个，也不即时迁移。
     * 匿名请求可反复触发，走限频；与 {@link #logEmailTakenLocally} 同样经这里转一道。
     *
     * @param uid UCenter uid（来自 UCenter 行，纯数字）
     */
    public static void logUidHeldByMultipleLocalUsers(String uid) {
        UID_SHARED_LOCALLY_LOG.log(Logger.Level.WARN, "UCenter user uid " + uid
                + " not resolved: multiple local users of this component hold this ucenter-uid", null);
    }

    public UserData getUser(LookupColumn column, String condition, RealmModel realm) {
        return lookup(column, condition, realm);
    }

    public UserData getUser(LookupColumn column, int condition, RealmModel realm) {
        return lookup(column, condition, realm);
    }

    /**
     * 根据条件获取UCenter用户。
     * Discuz 允许同一邮箱注册多个账户，按邮箱查询命中多个用户时无法确定归属，视为未找到。
     *
     * @param column   查询列
     * @param condition 条件值（uid 列为 Integer，其余为 String）
     * @param realm    RealmModel
     * @return UserData；未找到或按邮箱查询有歧义时返回 null
     */
    private UserData lookup(LookupColumn column, Object condition, RealmModel realm) {
        try {
            return queryMember(column, condition, realm).orElse(null);
        } catch (ConnectionUnavailableException e) {
            // 拿不到连接的原因已由 DbConnectionManager 限频记录
            logger.debug(e.getMessage());
        } catch (Exception e) {
            LOOKUP_FAILURE_LOG.log(Logger.Level.ERROR, "Find UCenter User Error", e);
        }
        return null;
    }

    /**
     * 按列查询 members 表，区分「没有这一行」与「连接或查询失败」。只映射资料，不触发即时迁移。
     *
     * @return 找到的行；没有该行或按邮箱查询有歧义时为空
     * @throws SQLException 拿不到连接或查询失败
     */
    private Optional<UserData> queryMember(LookupColumn column, Object condition, RealmModel realm)
            throws SQLException {
        if (config.getPhoneNumberEnabled()) {
            // 映射行时要按版本决定读不读号码列。先确定版本再借连接（与按号码查找的顺序一致）：
            // 持有连接时再探测会嵌套借第二个连接，冷启动时并发登录就能把池耗尽
            ucenterVersion();
        }
        Connection conn = getConnection();
        if (conn == null) {
            throw new ConnectionUnavailableException();
        }
        try {
            String table = config.getTable("members");
            // 邮箱不是唯一索引，多取一行用于判断歧义；用户名与 uid 的查询保持原样
            String sql = "SELECT * FROM `" + table + "` WHERE `" + column.getColumn() + "`=?"
                    + (column == LookupColumn.EMAIL ? " ORDER BY `uid` LIMIT 2" : "");

            try (var stmt = conn.prepareStatement(sql)) {
                // 根据查询列设置查询参数
                switch (column) {
                    case UID -> stmt.setInt(1, (Integer) condition);
                    default -> stmt.setString(1, (String) condition);
                }

                // 执行查询并处理结果集
                try (ResultSet rs = stmt.executeQuery()) {
                    if (!rs.next()) {
                        return Optional.empty();
                    }
                    // 查询仅映射资料，不代表已验证密码或手机号归属。
                    UserData userData = mapUserData(rs, realm);
                    if (column == LookupColumn.EMAIL && rs.next()) {
                        EMAIL_SHARED_LOG.log(Logger.Level.WARN, "Email is shared by multiple UCenter users (uid "
                                + userData.getUserId() + ", " + rs.getString("uid") + "), skipping email lookup", null);
                        return Optional.empty();
                    }
                    return Optional.of(userData);
                }
            }
        } finally {
            connectionManager.releaseConnection(conn);
        }
    }

    /**
     * 按 uid 读 UCenter 行，供导入用户校验区分「行已不存在」与「暂时读不到」。只读资料，不触发即时迁移。
     *
     * @return 该 uid 的行；行不存在时为空
     * @throws SQLException 拿不到连接或查询失败
     */
    Optional<UserData> findUserByUid(int uid, RealmModel realm) throws SQLException {
        return queryMember(LookupColumn.UID, uid, realm);
    }

    /**
     * 将 members 表结果集当前行映射为 UserData。
     *
     * @param rs    已定位到目标行的结果集
     * @param realm RealmModel
     * @return 映射后的 UserData
     */
    private UserData mapUserData(ResultSet rs, RealmModel realm) throws SQLException {
        UserData userData = new UserData(this.session, realm, this.model, this.phoneNumberSync);
        userData.setUserId(rs.getString("uid"));
        userData.setEmail(rs.getString("email"));
        userData.setUsername(rs.getString("username"));
        userData.setPasswordHash(rs.getString("password"), rs.getString("salt"));
        userData.setCreatedTimestamp(rs.getLong("regdate") * 1000);
        applyPhoneNumber(userData, rs);
        return userData;
    }

    /**
     * 从结果集读取手机号；查询只携带号码，不赋予已验证状态。
     * 读到的空号码或不规范号码也要记下（视为 UCenter 没有号码），同步规则据此跟随上游解绑；
     * 未开启手机号同步、UCenter 低于 1.7.0 或读字段失败时保持「未读号码」，同步规则不做任何改动。
     */
    private void applyPhoneNumber(UserData userData, ResultSet rs) {
        if (!config.getPhoneNumberEnabled() || !isUCenter170()) {
            return;
        }
        try {
            String fullPhoneNumber = PhoneNumberUtils.formatUCenterPhone(
                    rs.getString("secmobicc"), rs.getString("secmobile"));
            userData.setPhoneNumber(fullPhoneNumber);
            if (fullPhoneNumber != null) {
                logger.debugf("Phone number synced for user %s: %s",
                        userData.getUsername(), maskPhoneNumber(fullPhoneNumber));
            } else {
                logger.debugf("Skipping phone number for user %s: secmobicc/secmobile empty or invalid",
                        userData.getUsername());
            }
        } catch (SQLException e) {
            logger.infof("Phone number fields not available (secmobicc/secmobile), "
                    + "skipping phone number sync for user %s", userData.getUsername());
        }
    }

    /**
     * 手机号脱敏，供日志输出避免泄露完整号码；对任何输入都安全。
     * 先按 phone-provider 属性格式解析，合规的输出规整后的 "+区号 " 前缀与号码末 4 位，中间以 * 替代；
     * 不合规的（可能是用户在 Keycloak 里写的任意值，含换行等控制字符）一律输出固定的 {@code (invalid)}，原值不进日志。
     *
     * @param phoneNumber 形如 "+86 13800138000" 的号码，可为 null 或任意字符串
     * @return 脱敏后的字符串，如 "+86 *******8000"；null 时为 {@code (none)}，不合规时为 {@code (invalid)}
     */
    static String maskPhoneNumber(String phoneNumber) {
        if (phoneNumber == null) {
            return "(none)";
        }
        Optional<PhoneNumber> parsed = PhoneNumberUtils.parsePhoneAttribute(phoneNumber);
        if (parsed.isEmpty()) {
            return "(invalid)";
        }
        // 号码至少 5 位纯数字，末 4 位之外至少还有 1 位被遮住
        String number = parsed.get().number();
        return "+" + parsed.get().areaCode() + " " + "*".repeat(number.length() - 4)
                + number.substring(number.length() - 4);
    }

    /**
     * 按手机号反查 UCenter 用户，用于短信登录 / 手机号+密码登录时定位尚未迁移的用户。
     * 查询只定位账号，不代表已证明号码归属。只做走索引的精确匹配，不扫描全表；
     * 同一号码对应多个 UCenter 用户时无法确定归属，视为未找到。
     *
     * @param areaCode 区号（不带 +）
     * @param number   号码（纯数字）
     * @param realm    RealmModel
     * @return 唯一匹配到的 UserData，未找到或有歧义时返回 null
     */
    UserData getUserByPhoneNumber(String areaCode, String number, RealmModel realm) {
        if (!config.getPhoneNumberEnabled() || !isUCenter170()) {
            return null;
        }
        List<UserData> rows;
        try {
            rows = queryByPhone(areaCode, number, rs -> mapUserData(rs, realm));
        } catch (ConnectionUnavailableException e) {
            // 拿不到连接的原因已由 DbConnectionManager 限频记录
            logger.debug(e.getMessage());
            return null;
        } catch (Exception e) {
            PHONE_LOOKUP_FAILURE_LOG.log(Logger.Level.ERROR, "Find UCenter User by phone number error", e);
            return null;
        }
        if (rows.size() > 1) {
            // Discuz 只在应用层校验手机号唯一，同号多人时无法确定归属，不迁移任何一方
            PHONE_SHARED_LOG.log(Logger.Level.WARN, "Phone number " + maskPhoneNumber("+" + areaCode + " " + number)
                    + " is shared by multiple UCenter users (uid " + rows.get(0).getUserId() + ", "
                    + rows.get(1).getUserId() + "), skipping phone lookup", null);
            return null;
        }
        return rows.isEmpty() ? null : rows.get(0);
    }

    /**
     * 用与 {@link #getUserByPhoneNumber} 相同的精确查询确认号码在 UCenter 只属于一个 uid，
     * 供 {@link PhoneNumberSync} 在标记已验证、认领升级前的验证前核对归属。
     *
     * @param phoneNumber "+区号 号码"
     * @return 查询完成时为唯一持有人（没有、有多个或号码不规范时 uid 为 null）；
     * 拿不到连接、查询失败、未开启手机号同步或不能确认是 1.7.0+ 时为 {@link PhoneOwnership#UNKNOWN}
     */
    PhoneOwnership uniquePhoneOwnerUid(String phoneNumber) {
        if (!config.getPhoneNumberEnabled() || !isUCenter170()) {
            return PhoneOwnership.UNKNOWN;
        }
        Optional<PhoneNumber> parsed = PhoneNumberUtils.parsePhoneAttribute(phoneNumber);
        if (parsed.isEmpty()) {
            return PhoneOwnership.of(null);
        }
        try {
            List<String> uids = queryByPhone(parsed.get().areaCode(), parsed.get().number(),
                    rs -> rs.getString("uid"));
            return PhoneOwnership.of(uids.size() == 1 ? uids.get(0) : null);
        } catch (ConnectionUnavailableException e) {
            // 拿不到连接的原因已由 DbConnectionManager 限频记录
            logger.debug(e.getMessage());
            return PhoneOwnership.UNKNOWN;
        } catch (Exception e) {
            PHONE_OWNER_FAILURE_LOG.log(Logger.Level.WARN,
                    "Cannot confirm UCenter owner of phone number " + maskPhoneNumber(phoneNumber), e);
            return PhoneOwnership.UNKNOWN;
        }
    }

    /**
     * 按号码精确查询 members 表，最多取两行用于判断歧义；连接在 finally 中归还。
     *
     * @throws SQLException 拿不到连接或查询失败
     */
    private <T> List<T> queryByPhone(String areaCode, String number, RowMapper<T> mapper) throws SQLException {
        Connection conn = getConnection();
        if (conn == null) {
            throw new ConnectionUnavailableException();
        }
        try {
            String table = config.getTable("members");
            // secmobicc 在库中可能带或不带前导 +，两种都匹配；取两行用于判断号码是否有歧义
            String sql = "SELECT * FROM `" + table + "` WHERE `secmobile`=? AND `secmobicc` IN (?, ?) ORDER BY `uid` LIMIT 2";
            try (var stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, number);
                stmt.setString(2, areaCode);
                stmt.setString(3, "+" + areaCode);
                try (ResultSet rs = stmt.executeQuery()) {
                    List<T> rows = new ArrayList<>(2);
                    while (rs.next()) {
                        rows.add(mapper.map(rs));
                    }
                    return rows;
                }
            }
        } finally {
            connectionManager.releaseConnection(conn);
        }
    }

    @Override
    public UserModel getUserByUsername(RealmModel realm, String username) {
        UserData userData = this.getUser(LookupColumn.USERNAME, username, realm);
        if (userData == null) {
            // 用户名来自请求，原值不进日志（可带换行伪造日志），只记长度
            logger.debugf("Cannot find user from UCenter Database by username (length %d)",
                    username == null ? 0 : username.length());
            return null;
        }
        return userData.getLocalUser(realm);
    }

    @Override
    public UserModel getUserByEmail(RealmModel realm, String email) {
        UserData userData = this.getUser(LookupColumn.EMAIL, email, realm);
        if (userData == null) {
            // 邮箱来自请求，原值不进日志，只记长度
            logger.debugf("Cannot find user from UCenter Database by email (length %d)",
                    email == null ? 0 : email.length());
            return null;
        }
        return userData.getLocalUser(realm);
    }

    @Override
    public UserModel getUserById(RealmModel realm, String id) {
        StorageId storageId = new StorageId(id);
        if (storageId.getProviderId().equals(model.getId())) {
            String externalId = storageId.getExternalId();
            try {
                int uid = Integer.parseInt(externalId);
                UserData userData = this.getUser(LookupColumn.UID, uid, realm);
                if (userData != null) {
                    return userData.getLocalUser(realm);
                }
            } catch (NumberFormatException e) {
                // externalId 来自外部请求，原值不进日志，防止日志伪造
                logger.debugf("Invalid uid format (length %d)", externalId == null ? 0 : externalId.length());
            }
        }
        return null;
    }

    /**
     * 按用户属性查询用户，只处理 phoneNumber，其它属性一律不查询 UCenter，避免无谓的数据库访问。
     * phone-provider 按号码找人时以 "+区号 号码" 调用这里：按号码精确定位 UCenter 用户并按需即时迁移，
     * 再按 {@link PhoneNumberSync} 的规则同步号码，本地号码与 UCenter 一致时才返回该用户。
     * 查询本身不证明号码归属：只有开启「信任 UCenter 手机号」时号码才会被标记为已验证；
     * 未开启时 phone-provider 只认已验证号码，用户须先完成 UCenter 密码登录或独立的短信验证。
     * 信任开启时，UCenter 表明号码只属于这个 uid，本插件联邦的其他用户仍以插件写入的该号码保持已验证的，撤销其验证。
     */
    @Override
    public Stream<UserModel> searchForUserByUserAttributeStream(RealmModel realm, String attrName, String attrValue) {
        if (!"phoneNumber".equals(attrName) || attrValue == null || attrValue.trim().isEmpty()) {
            return Stream.empty();
        }
        if (!config.getPhoneNumberEnabled() || !isUCenter170()) {
            return Stream.empty();
        }

        // 解析 "+区号 号码"
        Optional<PhoneNumber> parsed = PhoneNumberUtils.parsePhoneAttribute(attrValue);
        if (parsed.isEmpty()) {
            return Stream.empty();
        }
        PhoneNumber phone = parsed.get();

        UserData userData = getUserByPhoneNumber(phone.areaCode(), phone.number(), realm);
        if (userData == null || !phone.full().equals(userData.getPhoneNumber())) {
            return Stream.empty();
        }
        // 先撤销旧持有人，再迁移 / 同步本人，本人标记已验证时就不会与旧持有人冲突
        phoneNumberSync.revokeStaleHolders(realm, phone.full(), userData.getUserId());

        // getLocalUser 对已有账号（含并发迁移）同时检查 provider 与 uid。
        UserModel localUser = userData.getLocalUser(realm);
        if (localUser == null) {
            return Stream.empty();
        }
        if (userData.isLocalUserCreated()) {
            // 刚即时迁移的用户在建号时已按同一规则同步过号码，写入的就是这个号码，不再同步第二次
            return Stream.of(localUser);
        }
        // 用户自行改号或在 Keycloak 解绑过号码时不返回，也不覆盖；外部撤销的验证不改回。
        return phoneNumberSync.sync(realm, localUser, userData.getUpstreamPhone(), false)
                ? Stream.of(localUser) : Stream.empty();
    }

    /**
     * 不向管理台/常规搜索暴露未迁移的 UCenter 用户；他们仅在登录时按需迁移。
     */
    @Override
    public Stream<UserModel> searchForUserStream(RealmModel realm, Map<String, String> params,
                                                 Integer firstResult, Integer maxResults) {
        return Stream.empty();
    }

    @Override
    public Stream<UserModel> getGroupMembersStream(RealmModel realm, GroupModel group,
                                                   Integer firstResult, Integer maxResults) {
        return Stream.empty();
    }

    /**
     * 全同步仅信任 UCenter，清除历史本地密码以阻断 Keycloak 的本地验证回退。
     * 单次迁移仅在本地无密码时验证 UCenter，成功后本地凭据成为权威源。
     */
    @Override
    public boolean isValid(RealmModel realm, UserModel user, CredentialInput passwd) {
        if (!supportsCredentialType(passwd.getType()) || !model.getId().equals(user.getFederationLink())) {
            return false;
        }
        boolean fullSync = config.getFullSyncEnabled();
        if (fullSync) {
            removeLocalPasswords(user);
        } else {
            try (Stream<CredentialModel> credentials = user.credentialManager()
                    .getStoredCredentialsByTypeStream(PasswordCredentialModel.TYPE)) {
                if (credentials.findAny().isPresent()) {
                    return false;
                }
            }
        }
        String uid = user.getFirstAttribute(UCENTER_UID_ATTR);
        if (uid == null || passwd.getChallengeResponse() == null) {
            return false;
        }
        UserData ucenterUser;
        try {
            ucenterUser = getUser(LookupColumn.UID, Integer.parseInt(uid), realm);
        } catch (NumberFormatException e) {
            logger.warn("Invalid ucenter-uid attribute; refusing username fallback");
            return false;
        }
        if (ucenterUser == null || !uid.equals(ucenterUser.getUserId())
                || !ucenterUser.validatePassword(passwd.getChallengeResponse())) {
            return false;
        }
        if (!fullSync && !user.credentialManager().updateCredential(passwd)) {
            throw new ModelException("Failed to migrate UCenter password");
        }
        // 成功证明 UCenter 密码后按同步规则处理号码：绝不覆盖用户自行修改或解绑的号码，
        // 同一号码已被其他本地账户验证或在 UCenter 不只属于本人时不标记。
        // 这里的 user 是缓存层的适配器，读属性时可能转给 validate 返回的隐藏视图，sync 会改按本地库里的真实用户处理
        phoneNumberSync.sync(realm, user, ucenterUser.getUpstreamPhone(), true);
        return true;
    }

    /**
     * Keycloak 从本地库加载本组件联邦的用户时调用（调用点见 README「已知限制」）。
     * 只复核已验证的号码（{@link PhoneNumberSync#needsRecheck}）：按 ucenter-uid 主键回读 UCenter，
     * 由插件管理的号码跟随上游、行已不存在就撤销；没有标记、插件也没看过的（升级前验证的）号码
     * 与 UCenter 一致且 UCenter 只把它给了本人就认领，否则撤销。
     * 开启手机号同步时，还给缺 {@link PhoneNumberSync#PHONE_CHECKED_ATTR} 的用户补上它（升级前数据要等复核完成）。
     * <p>
     * 返回 null 会让 Keycloak 删除这个本地用户，抛异常会让它被当作存储不可用，所以总是返回用户本身或它的视图。
     * 需要复核却没能完成（拿不到连接、查询失败、版本探测失败、熔断期内）时不写任何属性，
     * 返回本次请求内隐藏 phoneNumberVerified 的视图：失败按未验证处理，让读取失败绕不过复核，密码登录不受影响。
     */
    @Override
    public UserModel validate(RealmModel realm, UserModel user) {
        try {
            return revalidateVerifiedPhone(realm, user);
        } catch (RuntimeException e) {
            return hideVerification(realm, user, "unexpected error", e);
        }
    }

    private UserModel revalidateVerifiedPhone(RealmModel realm, UserModel user) {
        if (!config.getPhoneNumberEnabled() || !model.getId().equals(user.getFederationLink())) {
            return user;
        }
        if (!PhoneNumberSync.awaitsUnmarkedRecheck(user)) {
            // 不是待复核的升级前数据：直接记下「已看过」，不查 UCenter。
            // 之后在 Keycloak 里做的短信验证没有标记，但不会再被当成升级前的数据撤销
            PhoneNumberSync.markChecked(user);
        }
        if (!PhoneNumberSync.needsRecheck(user)) {
            return user;
        }
        // 熔断期内 ucenterVersion 不探测，只用已缓存的结果
        boolean circuitOpen = isCircuitOpen();
        UCenterVersion version = ucenterVersion();
        if (version == UCenterVersion.LEGACY) {
            // 旧版本没有号码列，没有可复核的依据。待复核的升级前数据也不记「已看过」：
            // 版本判断有误（如表前缀配错）、之后改正为 1.7.0+ 时，这次复核仍会进行
            return user;
        }
        if (circuitOpen) {
            return hideVerification(realm, user, "UCenter failed recently", null);
        }
        if (version == UCenterVersion.UNKNOWN) {
            return hideVerification(realm, user, "UCenter version unknown", null);
        }
        String uid = user.getFirstAttribute(UCENTER_UID_ATTR);
        int ucenterUid;
        try {
            ucenterUid = Integer.parseInt(uid);
        } catch (NumberFormatException e) {
            // ucenter-uid 损坏：永远核实不了归属。隐藏不会自行恢复，还会让号码转不出去（隐藏视图拒绝写 "false"），
            // 所以与「行已不存在」同样撤销
            phoneNumberSync.revokeVerification(realm, user, REVOKE_REASON_INVALID_UID);
            return user;
        }
        Optional<UserData> row;
        try {
            row = findUserByUid(ucenterUid, realm);
        } catch (SQLException e) {
            recordUCenterFailure();
            return hideVerification(realm, user, "query failed", e);
        }
        if (row.isEmpty()) {
            // 记解析后的整数，不记属性原文
            phoneNumberSync.revokeVerification(realm, user, "UCenter uid " + ucenterUid + " no longer exists");
            return user;
        }
        UserData upstream = row.get();
        if (!uid.equals(upstream.getUserId())) {
            // 例如属性是 "0101"、查回来的是 101：同样是数据损坏，撤销
            phoneNumberSync.revokeVerification(realm, user, REVOKE_REASON_UID_MISMATCH);
            return user;
        }
        if (!upstream.getUpstreamPhone().read()) {
            // 配置问题（版本判断、表结构），可能是暂时的：保持隐藏
            return hideVerification(realm, user, "phone number columns unreadable", null);
        }
        if (!phoneNumberSync.recheck(realm, user, upstream.getUpstreamPhone())) {
            // 号码归属查询失败（原因已由归属查询限频记录）：与读不到 UCenter 同样处理
            recordUCenterFailure();
            return hideVerification(realm, user, "phone number owner query failed", null);
        }
        return user;
    }

    private UserModel hideVerification(RealmModel realm, UserModel user, String reason, Throwable error) {
        VALIDATION_FAILURE_LOG.log(Logger.Level.WARN, "Cannot re-check verified phone number of user " + user.getId()
                + " against UCenter (" + reason + "), treating it as unverified for this request", error);
        return phoneNumberSync.hideVerification(realm, user);
    }

    private void removeLocalPasswords(UserModel user) {
        // 先关闭读取流再删除，避免修改正在遍历的存储结果集。
        java.util.List<String> ids;
        try (Stream<CredentialModel> credentials = user.credentialManager()
                .getStoredCredentialsByTypeStream(PasswordCredentialModel.TYPE)) {
            ids = credentials.map(CredentialModel::getId).toList();
        }
        for (String id : ids) {
            if (!user.credentialManager().removeStoredCredentialById(id)) {
                throw new ModelException("Failed to invalidate local UCenter password");
            }
        }
    }

    /**
     * 全同步写入 UCenter 成功后返回 true，阻止继续创建本地密码。
     * 失败标记 Keycloak 事务回滚并抛出异常，不能伪装成本地更新成功。
     */
    @Override
    public boolean updateCredential(RealmModel realm, UserModel user, CredentialInput input) {
        if (!supportsCredentialType(input.getType()) || !model.getId().equals(user.getFederationLink())
                || !config.getFullSyncEnabled()) {
            return false;
        }
        Connection conn = null;
        try {
            String uid = user.getFirstAttribute(UCENTER_UID_ATTR);
            if (uid == null || input.getChallengeResponse() == null) {
                throw new ModelException("Missing UCenter uid or password");
            }
            int userId = Integer.parseInt(uid);
            // 短路本地 PasswordCredentialProvider 后仍须执行 Keycloak 密码策略。
            PolicyError error = session.getProvider(PasswordPolicyManagerProvider.class)
                    .validate(realm, user, input.getChallengeResponse());
            if (error != null) {
                throw new ModelException(error.getMessage(), error.getParameters());
            }
            // 版本决定写哪种哈希；探测失败时不能猜，按写回失败处理
            UCenterVersion version = ucenterVersion();
            if (version == UCenterVersion.UNKNOWN) {
                throw new ModelException("Cannot determine UCenter version for password update");
            }
            boolean bcrypt = version == UCenterVersion.UCENTER_170;
            String salt = bcrypt ? "" : UCenterUtils.makeSalt();
            String hash = bcrypt ? UCenterUtils.bcrypt(input.getChallengeResponse())
                    : UCenterUtils.makeHash(input.getChallengeResponse(), salt);
            conn = getConnection();
            if (conn == null) {
                throw new ModelException("Cannot connect to UCenter for password update");
            }
            try (var stmt = conn.prepareStatement(
                    "UPDATE `" + config.getTable("members") + "` SET `password`=?, `salt`=? WHERE `uid`=?")) {
                stmt.setString(1, hash);
                stmt.setString(2, salt);
                stmt.setInt(3, userId);
                if (stmt.executeUpdate() != 1) {
                    throw new ModelException("UCenter password update did not affect exactly one user");
                }
            }
            removeLocalPasswords(user);
            return true;
        } catch (Exception e) {
            session.getTransactionManager().setRollbackOnly();
            if (e instanceof ModelException modelException) {
                throw modelException;
            }
            throw new ModelException("Failed to update UCenter password", e);
        } finally {
            if (conn != null) {
                connectionManager.releaseConnection(conn);
            }
        }
    }

    @Override
    public boolean supportsCredentialType(String credentialType) {
        return credentialType.equals(PasswordCredentialModel.TYPE);
    }

    @Override
    public boolean isConfiguredFor(RealmModel realm, UserModel user, String credentialType) {
        return supportsCredentialType(credentialType);
    }

    @Override
    public void disableCredentialType(RealmModel realm, UserModel user, String credentialType) {
    }

    @Override
    public Stream<String> getDisableableCredentialTypesStream(RealmModel realm, UserModel user) {
        return Stream.empty();
    }

    @Override
    public void close() {

    }
}
