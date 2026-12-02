package cn.isekai.keycloak.federation.ucenter.model;

import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync;
import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync.UpstreamPhone;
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
    private static final Logger logger = Logger.getLogger(UserData.class);
    private final ComponentModel model;
    // 邮箱是否标记为已验证，由 email-verified 配置决定（未配置默认 true 以兼容历史行为）
    private final boolean emailVerified;
    // 新建本地用户时按统一规则同步手机号
    private final PhoneNumberSync phoneNumberSync;

    /**
     * @param phoneNumberSync 联邦 provider 的手机号同步规则，带 UCenter 号码归属查询
     */
    public UserData(KeycloakSession session, RealmModel realm,
                    ComponentModel storageProviderModel, PhoneNumberSync phoneNumberSync) {
        super(session, realm, storageProviderModel);
        model = storageProviderModel;
        this.emailVerified = new UCenterConfig(storageProviderModel).getEmailVerified();
        this.phoneNumberSync = phoneNumberSync;
    }

    private String userId, email, userName, passwordHash, salt;
    private Long createdTime;
    // 未读号码（未开启手机号同步或 UCenter 低于 1.7.0）时同步规则不做任何改动
    private UpstreamPhone upstreamPhone = UpstreamPhone.NOT_READ;
    // 本对象的 getLocalUser 是否新建了本地用户（建号时已按同步规则写过号码）
    private boolean localUserCreated;

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
        this.storageId = null;
    }

    @Override
    public Long getCreatedTimestamp() {
        // 优先返回 UCenter 注册时间（regdate），缺失时回退当前时间
        return createdTime != null ? createdTime : System.currentTimeMillis();
    }

    @Override
    public String getId() {
        if (userId == null || userId.isBlank()) {
            throw new IllegalStateException("UCenter uid must be set before accessing the user ID");
        }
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
    
    /**
     * @return 规范化后的 UCenter 号码；没有号码、号码不规范或未读号码时为 null
     */
    public String getPhoneNumber() {
        return upstreamPhone.number();
    }

    /**
     * 记录读到的 UCenter 号码；传 null 表示读过、UCenter 没有号码或号码不规范。
     */
    public void setPhoneNumber(String phoneNumber) {
        this.upstreamPhone = UpstreamPhone.of(phoneNumber);
    }

    /**
     * @return 是否读过号码及读到的号码，交给 {@link PhoneNumberSync} 区分「没有号码」与「没读号码」
     */
    public UpstreamPhone getUpstreamPhone() {
        return upstreamPhone;
    }

    /**
     * @return {@link #getLocalUser} 是否新建了本地用户；并发迁移时取回的是对方建的用户，为 false
     */
    public boolean isLocalUserCreated() {
        return localUserCreated;
    }

    /**
     * 获取本地用户，如果不存在则自动创建。
     * 邮箱已被其他本地账户占用时不创建，等同于找不到用户，避免整次登录因唯一性冲突失败。
     *
     * @param realm RealmModel
     * @return UserModel；不存在归属匹配的本地用户且无法创建时返回 null
     */
    public UserModel getLocalUser(RealmModel realm) {
        if (userId == null || userId.isBlank()) {
            return null;
        }
        UserModel localUser = UserStoragePrivateUtil.userLocalStorage(session).getUserByUsername(realm, this.getUsername());
        if (localUser == null) {
            if (isEmailTakenLocally(realm)) {
                UCenterFederationProvider.logEmailTakenLocally(this.getUserId());
                return null;
            }
            logger.info("Local user not found, auto create user form UCenter: " + this.getUsername());
            // catch 范围只覆盖 addUser：后续 setEmail 等也可能抛 ModelDuplicateException
            //（如邮箱与其他用户重复），那类冲突必须让异常传播、由事务回滚半初始化用户
            try {
                localUser = UserStoragePrivateUtil.userLocalStorage(session).addUser(realm, this.getUsername());
            } catch (ModelDuplicateException e) {
                // 并发迁移冲突后也必须校验归属，不能接管同名的本地或其他联邦用户。
                // 若对方事务尚未提交而查不到用户，则原样抛出异常。
                logger.info("Concurrent JIT migration detected, reloading local user: " + this.getUsername());
                UserModel existing = UserStoragePrivateUtil.userLocalStorage(session)
                        .getUserByUsername(realm, this.getUsername());
                if (existing != null) {
                    return isLinkedUser(existing) ? existing : null;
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
            // 这一版本新建的用户：之后出现的已验证号码都不是升级前的数据，不按升级前数据复核
            PhoneNumberSync.markChecked(localUser);

            // 即时迁移不代表密码验证成功：号码按同步规则写入，只有开启「信任 UCenter 手机号」才可能标记已验证。
            // 没有号码或未验证时不写 phoneNumberVerified，属性缺失即未验证。
            phoneNumberSync.sync(realm, localUser, upstreamPhone, false);
            localUserCreated = true;

            return localUser;
        }
        return isLinkedUser(localUser) ? localUser : null;
    }

    /**
     * realm 不允许重复邮箱时，检查邮箱是否已被本地账户占用。
     * 按用户名未找到本地用户，所以占用者不会是本人。
     */
    private boolean isEmailTakenLocally(RealmModel realm) {
        // Keycloak 把空白邮箱存为 null，不参与唯一性约束
        if (realm.isDuplicateEmailsAllowed() || email == null || email.isBlank()) {
            return false;
        }
        try {
            return UserStoragePrivateUtil.userLocalStorage(session).getUserByEmail(realm, email) != null;
        } catch (ModelDuplicateException e) {
            // 本地已有多个账户使用该邮箱（realm 曾允许重复邮箱），同样视为已占用
            return true;
        }
    }

    private boolean isLinkedUser(UserModel user) {
        return userId != null && !userId.isBlank()
                && model.getId().equals(user.getFederationLink())
                && userId.equals(user.getFirstAttribute("ucenter-uid"));
    }
}