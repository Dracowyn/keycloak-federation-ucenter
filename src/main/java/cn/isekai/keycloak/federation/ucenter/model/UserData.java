package cn.isekai.keycloak.federation.ucenter.model;

import cn.isekai.keycloak.federation.ucenter.UCenterFederationProvider;
import cn.isekai.keycloak.federation.ucenter.UCenterUtils;
import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.StorageId;
import org.keycloak.storage.UserStoragePrivateUtil;
import org.keycloak.storage.adapter.AbstractUserAdapterFederatedStorage;

public class UserData extends AbstractUserAdapterFederatedStorage {
    private static final Logger logger = Logger.getLogger(UCenterFederationProvider.class);
    private final ComponentModel model;

    public UserData(KeycloakSession session, RealmModel realm,
                    ComponentModel storageProviderModel) {
        super(session, realm, storageProviderModel);
        model = storageProviderModel;

        this.setEnabled(true);
        this.setEmailVerified(true);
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
        return System.currentTimeMillis();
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
        return true;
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
            localUser = UserStoragePrivateUtil.userLocalStorage(session).addUser(realm, this.getUsername());
            localUser.setFederationLink(model.getId());
            localUser.setEmail(this.getEmail());
            localUser.setUsername(this.getUsername());
            localUser.setCreatedTimestamp(this.getCreatedTimestamp());
            localUser.setFirstName(this.getUsername());
            localUser.setEnabled(true);
            localUser.setEmailVerified(true);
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