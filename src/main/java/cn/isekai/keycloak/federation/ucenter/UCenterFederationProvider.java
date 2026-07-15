package cn.isekai.keycloak.federation.ucenter;

import cn.isekai.keycloak.federation.ucenter.model.UserData;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialInputUpdater;
import org.keycloak.credential.CredentialInputValidator;
import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.models.*;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStoragePrivateUtil;
import org.keycloak.storage.UserStorageProvider;
import org.keycloak.storage.user.UserLookupProvider;
import org.keycloak.storage.user.UserQueryProvider;

import java.sql.*;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

public class UCenterFederationProvider implements UserStorageProvider,
        UserLookupProvider,
        UserQueryProvider,
        CredentialInputValidator,
        CredentialInputUpdater {
    private static final Logger logger = Logger.getLogger(UCenterFederationProvider.class);

    // findBy 会被拼接进 SQL 列名，限定为白名单防止未来误用导致列名注入
    private static final Set<String> ALLOWED_FIND_BY = Set.of("username", "email", "uid");

    protected KeycloakSession session;
    protected ComponentModel model;
    protected UCenterConfig config;
    protected UCenterFederationProviderFactory factory;

    protected DbConnectionManager connectionManager;
    
    // 缓存的版本检测结果
    private final boolean isUCenter170;

    public UCenterFederationProvider(KeycloakSession session, ComponentModel model,
                                     UCenterFederationProviderFactory factory) {
        this.session = session;
        this.model = model;
        this.config = new UCenterConfig(model);
        this.factory = factory;

        this.connectionManager = DbConnectionManager.getInstance(config);
        
        // 在构造时执行版本检测（首次会执行，后续使用缓存）
        this.isUCenter170 = config.getUcenter170(connectionManager);
        
        logger.debug("UCenterFederationProvider initialized, version 1.7.0+: " + isUCenter170);
    }

    private Connection getConnection() {
        return connectionManager.getConnection();
    }

    public UserData getUser(String findBy, String condition, RealmModel realm) {
        return getUser(findBy, condition, String.class, realm);
    }

    public UserData getUser(String findBy, int condition, RealmModel realm) {
        return getUser(findBy, condition, Integer.class, realm);
    }

    /**
     * 根据条件获取UCenter用户
     *
     * @param findBy        username/email/uid
     * @param condition     条件值
     * @param conditionType 条件类型
     * @param realm         RealmModel
     * @return UserData
     */
    public UserData getUser(String findBy, Object condition, Class<?> conditionType, RealmModel realm) {
        // 校验查询列名：findBy 会被拼接进 SQL，只允许白名单内的列，防止列名注入
        if (!ALLOWED_FIND_BY.contains(findBy)) {
            logger.warn("Rejected getUser with disallowed findBy column: " + findBy);
            return null;
        }
        // 初始化返回值
        UserData userData = null;
        Connection conn = null;

        try {
            // 获取连接和表名
            conn = getConnection();
            if (conn == null) {
                logger.error("Failed to get database connection - connection is null");
                return null;
            }

            String table = config.getTable("members");

            try (var stmt = conn.prepareStatement("SELECT * FROM `" + table + "` WHERE `" + findBy + "`=?")) {
                // 根据条件类型设置查询参数
                if (conditionType.equals(String.class)) {
                    stmt.setString(1, (String) condition);
                } else if (conditionType.equals(Integer.class)) {
                    stmt.setInt(1, (Integer) condition);
                }

                // 执行查询并处理结果集
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        // 找到用户（手机号遵循 phone-number-verified 配置）
                        userData = mapUserData(rs, realm);
                    }
                }
            }
        } catch (Exception e) {
            logger.error("Find UCenter User Error", e);
        } finally {
            if (conn != null) {
                connectionManager.releaseConnection(conn);
            }
        }

        return userData;
    }

    /**
     * 将 members 表结果集当前行映射为 UserData。
     *
     * @param rs    已定位到目标行的结果集
     * @param realm RealmModel
     * @return 映射后的 UserData
     */
    private UserData mapUserData(ResultSet rs, RealmModel realm) throws SQLException {
        UserData userData = new UserData(this.session, realm, this.model);
        userData.setUserId(rs.getString("uid"));
        userData.setEmail(rs.getString("email"));
        userData.setUsername(rs.getString("username"));
        userData.setPasswordHash(rs.getString("password"), rs.getString("salt"));
        userData.setCreatedTimestamp(rs.getLong("regdate") * 1000);
        applyPhoneNumber(userData, rs);
        return userData;
    }

    /**
     * 从结果集读取 secmobicc/secmobile 并写入手机号（仅在启用手机号同步且为 UCenter 1.7.0+ 时生效）。
     * 手机号是否标记为已验证一律遵循 phone-number-verified 配置：安全上绝不在未认证的查询路径上
     * 强制标记为已验证；是否信任 UCenter 的 secmobile 由管理员通过该配置决定
     * （关闭时手机号直登对未验证用户不可用，这是预期行为）。
     */
    private void applyPhoneNumber(UserData userData, ResultSet rs) {
        if (!config.getPhoneNumberEnabled() || !isUCenter170) {
            return;
        }
        try {
            String fullPhoneNumber = PhoneNumberUtils.formatUCenterPhone(
                    rs.getString("secmobicc"), rs.getString("secmobile"));
            if (fullPhoneNumber != null) {
                userData.setPhoneNumber(fullPhoneNumber);
                userData.setPhoneNumberVerified(config.getPhoneNumberVerified());
                logger.debug("Phone number synced for user " + userData.getUsername() + ": "
                        + maskPhoneNumber(fullPhoneNumber));
            } else {
                logger.debug("Skipping phone number for user " + userData.getUsername() +
                        ": secmobicc/secmobile empty or invalid");
            }
        } catch (SQLException e) {
            logger.info("Phone number fields not available (secmobicc/secmobile), " +
                    "skipping phone number sync for user " + userData.getUsername());
        }
    }

    /**
     * 手机号脱敏，仅保留 "+区号 " 前缀与号码末 4 位，中间以 * 替代，供日志输出避免泄露完整号码。
     *
     * @param fullPhoneNumber 形如 "+86 13800138000" 的完整手机号
     * @return 脱敏后的字符串，如 "+86 *******8000"
     */
    private static String maskPhoneNumber(String fullPhoneNumber) {
        if (fullPhoneNumber == null) {
            return null;
        }
        int spaceIndex = fullPhoneNumber.indexOf(' ');
        String prefix = spaceIndex >= 0 ? fullPhoneNumber.substring(0, spaceIndex + 1) : "";
        String number = spaceIndex >= 0 ? fullPhoneNumber.substring(spaceIndex + 1) : fullPhoneNumber;
        if (number.length() <= 4) {
            return prefix + number;
        }
        int maskedLen = number.length() - 4;
        StringBuilder sb = new StringBuilder(prefix);
        for (int i = 0; i < maskedLen; i++) {
            sb.append('*');
        }
        sb.append(number.substring(maskedLen));
        return sb.toString();
    }

    /**
     * 按手机号反查 UCenter 用户，用于短信登录 / 手机号+密码登录时定位尚未迁移的用户。
     * 依据 UCenter 1.7.0+ 的 secmobicc/secmobile 字段匹配，命中用户的手机号是否标记已验证
     * 遵循 phone-number-verified 配置（不在此未认证路径上强制标记）。
     *
     * @param areaCode 区号（不带 +）
     * @param number   号码（纯数字）
     * @param realm    RealmModel
     * @return 匹配到的 UserData，未找到返回 null
     */
    private UserData getUserByPhoneNumber(String areaCode, String number, RealmModel realm) {
        if (!config.getPhoneNumberEnabled() || !isUCenter170) {
            return null;
        }
        Connection conn = null;
        try {
            conn = getConnection();
            if (conn == null) {
                logger.error("Failed to get database connection - connection is null");
                return null;
            }
            String table = config.getTable("members");
            // secmobicc 在库中可能带或不带前导 +，两种都匹配；ORDER BY 保证同号重复时结果确定
            String sql = "SELECT * FROM `" + table + "` WHERE `secmobile`=? AND (`secmobicc`=? OR `secmobicc`=?) ORDER BY `uid` LIMIT 1";
            try (var stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, number);
                stmt.setString(2, areaCode);
                stmt.setString(3, "+" + areaCode);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return mapUserData(rs, realm);
                    }
                }
            }
        } catch (Exception e) {
            logger.error("Find UCenter User by phone number error", e);
        } finally {
            if (conn != null) {
                connectionManager.releaseConnection(conn);
            }
        }
        return null;
    }

    @Override
    public UserModel getUserByUsername(RealmModel realm, String username) {
        UserData userData = this.getUser("username", username, realm);
        if (userData == null) {
            logger.info("Cannot find user from UCenter Database by username: " + username);
            return null;
        }
        return userData.getLocalUser(realm);
    }

    @Override
    public UserModel getUserByEmail(RealmModel realm, String email) {
        UserData userData = this.getUser("email", email, realm);
        if (userData == null) {
            logger.info("Cannot find user from UCenter Database by email: " + email);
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
                UserData userData = this.getUser("uid", uid, realm);
                if (userData != null) {
                    return userData.getLocalUser(realm);
                }
            } catch (NumberFormatException e) {
                logger.warn("Invalid uid format: " + externalId);
            }
        }
        return null;
    }

    /**
     * 按用户属性查询用户。phone-provider 的短信登录 / 手机号+密码登录都会以
     * searchForUserByUserAttributeStream(realm, "phoneNumber", "+区号 号码") 定位用户，
     * 这里据此把尚未迁移的 UCenter 用户按需即时迁移进来，从而支持"手机号直登"。
     * 其它属性一律不查询 UCenter，避免无谓的数据库访问。
     */
    @Override
    public Stream<UserModel> searchForUserByUserAttributeStream(RealmModel realm, String attrName, String attrValue) {
        if (!"phoneNumber".equals(attrName) || attrValue == null || attrValue.trim().isEmpty()) {
            return Stream.empty();
        }
        if (!config.getPhoneNumberEnabled() || !isUCenter170) {
            return Stream.empty();
        }

        // 解析 "+区号 号码"
        String[] parsed = PhoneNumberUtils.parsePhoneAttribute(attrValue);
        if (parsed == null) {
            return Stream.empty();
        }

        UserData userData = getUserByPhoneNumber(parsed[0], parsed[1], realm);
        if (userData == null || userData.getPhoneNumber() == null) {
            return Stream.empty();
        }

        UserModel localUser = UserStoragePrivateUtil.userLocalStorage(session)
                .getUserByUsername(realm, userData.getUsername());
        if (localUser == null) {
            // 未迁移：即时迁移并返回，使 phone-provider 能按手机号完成登录
            return Stream.of(userData.getLocalUser(realm));
        }

        // 已迁移用户：按本地手机号属性状态决定如何返回。
        // Keycloak 会按用户 ID 对聚合结果去重，故这里可安全返回该本地用户。
        String localPhone = localUser.getFirstAttribute("phoneNumber");
        if (localPhone == null) {
            // 情况1：在启用手机号同步之前迁移的老用户，本地无 phoneNumber 属性 → 回填。
            // 是否标记已验证遵循 phone-number-verified 配置，绝不在未认证查询路径上强制标记。
            localUser.setSingleAttribute("phoneNumber", userData.getPhoneNumber());
            localUser.setSingleAttribute("phoneNumberVerified",
                    config.getPhoneNumberVerified() ? "true" : "false");
            return Stream.of(localUser);
        }
        if (localPhone.equals(userData.getPhoneNumber())) {
            // 情况2：本地手机号与 UCenter 一致，原样返回本地用户，绝不改动其 phoneNumberVerified。
            // 安全上不在此未认证查询路径上翻转已验证状态：是否信任 UCenter 手机号由管理员通过
            // phone-number-verified 配置在迁移时决定，配置关闭时未验证用户无法用手机号直登，这是预期行为。
            return Stream.of(localUser);
        }
        // 情况3：本地手机号与 UCenter 不一致（用户已自行改号），不干预，交由本地存储按其真实号码处理
        return Stream.empty();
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
     * 验证密码方法，当启用完全同步模式时，如果本地存储的密码和UCenter用户的密码不匹配，更新本地存储的密码
     * 当禁用完全同步模式时，只有当没有本地账户时才使用UCenter用户验证
     * 注意：密码验证使用 UserData 中的 validatePassword 方法，该方法会根据 salt 是否为空自动选择算法
     *
     * @param realm  RealmModel
     * @param user   UserModel
     * @param passwd CredentialInput
     * @return boolean
     */
    @Override
    public boolean isValid(RealmModel realm, UserModel user, CredentialInput passwd) {
        // 从存储的凭据中获取密码凭据流
        Stream<CredentialModel> credentialModelListStream = user.credentialManager()
                .getStoredCredentialsByTypeStream(PasswordCredentialModel.TYPE);
        // 根据用户属性获取UCenter用户
        String uidStr = user.getFirstAttribute("ucenter-uid");
        UserData ucenterUser;
        if (uidStr != null) {
            try {
                ucenterUser = getUser("uid", Integer.parseInt(uidStr), realm);
            } catch (NumberFormatException e) {
                // ucenter-uid 属性异常（非数字）时回退为按用户名查询
                logger.warn("Invalid ucenter-uid attribute '" + uidStr + "', falling back to username lookup");
                ucenterUser = getUser("username", user.getUsername(), realm);
            }
        } else {
            ucenterUser = getUser("username", user.getUsername(), realm);
        }

        // 如果UCenter用户不存在，验证失败
        if (ucenterUser == null) {
            return false;
        }
        // 查看配置是否启用完全同步模式
        boolean fullSync = this.config.getFullSyncEnabled();
        if (fullSync) {
            // 当完全同步模式启用时，如果UCenter用户密码验证成功
            if (ucenterUser.validatePassword(passwd.getChallengeResponse())) {
                // 确保本地凭据与 UCenter 保持一致：首登（本地无凭据）或本地哈希漂移（不匹配）时
                // 都写入/刷新本地凭据。注意 updateCredential 短路已返回 false，本地存储会真正落库。
                CredentialModel credentialModel = credentialModelListStream.findFirst().orElse(null);
                boolean shouldUpdate;
                if (credentialModel == null) {
                    // 首登：本地尚无凭据，需建立本地凭据
                    shouldUpdate = true;
                } else {
                    PasswordCredentialModel storedPassword = PasswordCredentialModel
                            .createFromCredentialModel(credentialModel);
                    PasswordHashProvider hash = session.getProvider(PasswordHashProvider.class,
                            storedPassword.getPasswordCredentialData().getAlgorithm());
                    // 本地哈希与输入不一致（漂移）时刷新；hash provider 缺失时保持原有判空不处理
                    shouldUpdate = hash != null && !hash.verify(passwd.getChallengeResponse(), storedPassword);
                }
                if (shouldUpdate) {
                    user.credentialManager().updateCredential(passwd);
                }
                return true;
            }
        } else {
            // 当完全同步模式禁用时，只有当没有本地账户时才使用UCenter用户验证
            if (credentialModelListStream.findAny().isEmpty() &&
                    ucenterUser.validatePassword(passwd.getChallengeResponse())) {
                // 如果UCenter用户密码验证成功，更新本地存储的密码
                user.credentialManager().updateCredential(passwd);
                return true;
            }
        }
        return false;
    }

    /**
     * 更新密码。
     * <p>
     * 短路语义说明：Keycloak 的 UserCredentialManager.updateCredential 会先调用本 federation
     * provider 的 CredentialInputUpdater，任一 updater 返回 true 即短路，本地 PasswordCredentialProvider
     * 不再执行、本地哈希得不到更新。为实现 UCenter + 本地双写，本方法在完全同步模式下把新密码写回
     * UCenter 后**返回 false**，让调用链继续落到本地存储，二者同时得到最新哈希；否则本地哈希会永远过期。
     *
     * @param realm RealmModel
     * @param user  UserModel
     * @param input CredentialInput
     * @return 一律返回 false（不短路），以便本地存储同步更新密码
     */
    @Override
    public boolean updateCredential(RealmModel realm, UserModel user, CredentialInput input) {
        //如果输入类型为密码并且用户的联合链接等于此模型的ID，并且启用了完全同步则更改ucenter中的用户密码
        if (PasswordCredentialModel.TYPE.equals(input.getType()) && this.model.getId().equals(user.getFederationLink())
                && this.config.getFullSyncEnabled()) {

            String uidStr = user.getFirstAttribute("ucenter-uid");
            if (uidStr == null) {
                return false;
            }

            //创建盐和密码哈希
            // 如果是UCenter 1.7.0 及以上版本，使用bcrypt算法
            String passwordHash;
            String salt;
            if (this.isUCenter170) {
                passwordHash = UCenterUtils.bcrypt(input.getChallengeResponse());
                salt = "";
            } else {
                salt = UCenterUtils.makeSalt();
                passwordHash = UCenterUtils.makeHash(input.getChallengeResponse(), salt);
            }

            Connection conn = null;
            try {
                conn = getConnection();
                try (var stmt = conn.prepareStatement(
                        "UPDATE `" + config.getTable("members") + "` SET `password`=?, `salt`=? WHERE `uid`=?")) {
                    logger.info("Update user password at UCenter: " + user.getUsername());

                    stmt.setString(1, passwordHash);
                    stmt.setString(2, salt);
                    stmt.setInt(3, Integer.parseInt(uidStr));

                    if (stmt.executeUpdate() == 0) {
                        logger.warn("No UCenter row updated for password change, uid=" + uidStr);
                    }
                }
            } catch (Exception e) {
                logger.error("Failed to update user password at UCenter", e);
            } finally {
                if (conn != null) {
                    connectionManager.releaseConnection(conn);
                }
            }
        }
        // 返回 false 让本地存储的 PasswordCredentialProvider 继续执行，实现 UCenter+本地双写
        return false;
    }

    @Override
    public void preRemove(RealmModel realm) {

    }

    @Override
    public void preRemove(RealmModel realm, RoleModel role) {

    }

    @Override
    public void preRemove(RealmModel realm, GroupModel group) {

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
