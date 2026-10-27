package cn.isekai.keycloak.federation.ucenter;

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
import org.keycloak.storage.user.UserLookupProvider;
import org.keycloak.storage.user.UserQueryProvider;
import org.keycloak.policy.PasswordPolicyManagerProvider;
import org.keycloak.policy.PolicyError;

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
                        // 查询仅映射资料，不代表已验证密码或手机号归属。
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
     * 从结果集读取手机号；查询只携带号码，不赋予已验证状态。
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
     * 查询只定位账号，不代表已证明号码归属。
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
            // 精确查询保留普通索引；仅未命中时流式扫描历史格式，复用迁移的规范化函数。
            // 不依赖 MySQL 8 的 REGEXP_REPLACE，也不在索引列上套函数。
            String expected = "+" + areaCode + " " + number;
            try (var stmt = conn.prepareStatement("SELECT * FROM `" + table + "` ORDER BY `uid`",
                    ResultSet.TYPE_FORWARD_ONLY, ResultSet.CONCUR_READ_ONLY)) {
                stmt.setFetchSize(Integer.MIN_VALUE);
                try (ResultSet rs = stmt.executeQuery()) {
                    while (rs.next()) {
                        if (expected.equals(PhoneNumberUtils.formatUCenterPhone(
                                rs.getString("secmobicc"), rs.getString("secmobile")))) {
                            return mapUserData(rs, realm);
                        }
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

        // getLocalUser 对已有账号（含并发迁移）同时检查 provider 与 uid。
        UserModel localUser = userData.getLocalUser(realm);
        if (localUser == null) {
            return Stream.empty();
        }
        String localPhone = localUser.getFirstAttribute("phoneNumber");
        if (localPhone == null) {
            localUser.setSingleAttribute("phoneNumber", userData.getPhoneNumber());
            localUser.setSingleAttribute("phoneNumberVerified", "false");
            return Stream.of(localUser);
        }
        // 用户自行改号时不覆盖；已有已验证状态也不因查询而改变。
        return localPhone.equals(userData.getPhoneNumber()) ? Stream.of(localUser) : Stream.empty();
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
        String uid = user.getFirstAttribute("ucenter-uid");
        if (uid == null || passwd.getChallengeResponse() == null) {
            return false;
        }
        UserData ucenterUser;
        try {
            ucenterUser = getUser("uid", Integer.parseInt(uid), realm);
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
        // 只有成功证明 UCenter 密码后才允许信任相同号码，绝不覆盖用户自行修改的号码。
        String phone = ucenterUser.getPhoneNumber();
        if (phone != null) {
            String localPhone = user.getFirstAttribute("phoneNumber");
            if (localPhone == null) {
                user.setSingleAttribute("phoneNumber", phone);
                user.setSingleAttribute("phoneNumberVerified", "false");
            }
            if ((localPhone == null || phone.equals(localPhone)) && config.getPhoneNumberVerified()) {
                user.setSingleAttribute("phoneNumberVerified", "true");
            }
        }
        return true;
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
            String uid = user.getFirstAttribute("ucenter-uid");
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
            String salt = isUCenter170 ? "" : UCenterUtils.makeSalt();
            String hash = isUCenter170 ? UCenterUtils.bcrypt(input.getChallengeResponse())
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
