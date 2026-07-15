package cn.isekai.keycloak.federation.ucenter.model;

import cn.isekai.keycloak.federation.ucenter.UCenterConfig;
import cn.isekai.keycloak.federation.ucenter.UCenterFederationProvider;
import cn.isekai.keycloak.federation.ucenter.UCenterUtils;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStoragePrivateUtil;
import org.keycloak.storage.adapter.AbstractUserAdapterFederatedStorage;

public class UserData extends AbstractUserAdapterFederatedStorage {
    private static final Logger logger = Logger.getLogger(UCenterFederationProvider.class);
    private final ComponentModel model;
    // 邮箱是否标记为已验证，由 email-verified 配置决定（未配置默认 true 以兼容历史行为）
    private final boolean emailVerified;

    public UserData(KeycloakSession session, RealmModel realm,
                    ComponentModel storageProviderModel) {
        super(session, realm, storageProviderModel);
        model = storageProviderModel;
        this.emailVerified = new UCenterConfig(storageProviderModel).getEmailVerified();

        this.setEnabled(true);
        this.setEmailVerified(this.emailVerified);
    }

    protected String userId, email, userName, passwordHash, salt;
    protected Long createdTime;
    protected String phoneNumber;
    protected boolean phoneNumberVerified;

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    @Override
    public Long getCreatedTimestamp() {
        // 优先返回 UCenter 注册时间（regdate），缺失时回退当前时间
        return createdTime != null ? createdTime : System.currentTimeMillis();
    }

    @Override
    public String getId() {
        if (storageId == null) {
            storageId = new StorageId(model.getId(), this.userId);
        }
        return storageId.getId();
    }

    @Override
    public String getFirstName() {
        return this.userName;
    }

    @Override
    public String getLastName() {
        return "";
    }

    @Override
    public String getUsername() {
        return this.userName;
    }

    @Override
    public void setUsername(String username) {
        this.userName = username;
    }

    public void setPasswordHash(String passwordHash, String salt) {
        this.passwordHash = passwordHash;
        this.salt = salt;
    }

    /**
     * 验证密码是否正确
     * bcrypt 密码验证时如果 salt 为空则使用 BCrypt 验证，否则使用 MD5 验证。
     *
     * @param password 待验证的密码
     * @return 如果密码正确返回 true，否则返回 false
     */
    public boolean validatePassword(String password) {
        // 如果salt为空（含null）则使用bcrypt验证
        if (this.salt == null || this.salt.isEmpty()) {
            return UCenterUtils.validatePassword(password, this.passwordHash);
        } else {
            return UCenterUtils.validatePassword(password, this.passwordHash, this.salt);
        }
    }

    @Override
    public boolean isEmailVerified() {
        return this.emailVerified;
    }

    @Override
    public boolean isEnabled() {
        return true;
    }


    @Override
    public void setCreatedTimestamp(Long timestamp) {
        this.createdTime = timestamp;
    }

    @Override
    public String getEmail() {
        return email;
    }

    @Override
    public void setEmail(String email) {
        this.email = email;
    }
    
    public String getPhoneNumber() {
        return phoneNumber;
    }
    
    public void setPhoneNumber(String phoneNumber) {
        this.phoneNumber = phoneNumber;
    }
    
    public boolean isPhoneNumberVerified() {
        return phoneNumberVerified;
    }
    
    public void setPhoneNumberVerified(boolean phoneNumberVerified) {
        this.phoneNumberVerified = phoneNumberVerified;
    }

    /**
     * 获取本地用户，如果不存在则自动创建
     *
     * @param realm RealmModel
     * @return UserModel
     */
    public UserModel getLocalUser(RealmModel realm) {
        UserModel localUser = UserStoragePrivateUtil.userLocalStorage(session).getUserByUsername(realm, this.getUsername());
        if (localUser == null) {
            logger.info("Local user not found, auto create user form UCenter: " + this.getUsername());
            // catch 范围只覆盖 addUser：后续 setEmail 等也可能抛 ModelDuplicateException
            //（如邮箱与其他用户重复），那类冲突必须让异常传播、由事务回滚半初始化用户
            try {
                localUser = UserStoragePrivateUtil.userLocalStorage(session).addUser(realm, this.getUsername());
            } catch (ModelDuplicateException e) {
                // 并发双请求同时即时迁移会触发用户名唯一约束冲突：另一个请求已创建该用户，
                // 重新查询一次并返回；仍查不到（对方事务未提交）才原样抛出，由用户重试
                logger.info("Concurrent JIT migration detected, reloading local user: " + this.getUsername());
                UserModel existing = UserStoragePrivateUtil.userLocalStorage(session)
                        .getUserByUsername(realm, this.getUsername());
                if (existing != null) {
                    return existing;
                }
                throw e;
            }
            localUser.setFederationLink(model.getId());
            localUser.setEmail(this.getEmail());
            localUser.setUsername(this.getUsername());
            localUser.setCreatedTimestamp(this.getCreatedTimestamp());
            localUser.setFirstName(this.getUsername());
            localUser.setEnabled(true);
            localUser.setEmailVerified(this.emailVerified);
            localUser.setSingleAttribute("ucenter-uid", this.getUserId());

            // 设置手机号属性
            if (this.phoneNumber != null && !this.phoneNumber.isEmpty()) {
                localUser.setSingleAttribute("phoneNumber", this.phoneNumber);
                localUser.setSingleAttribute("phoneNumberVerified",
                    this.phoneNumberVerified ? "true" : "false");
            }

            return localUser;
        }
        return localUser;
    }
}