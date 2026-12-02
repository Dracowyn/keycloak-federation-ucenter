package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.storage.UserStorageProviderFactory;

import java.util.List;

public class UCenterFederationProviderFactory implements UserStorageProviderFactory<UCenterFederationProvider> {
    private static final Logger logger = Logger.getLogger(UCenterFederationProviderFactory.class);
    public static final String PROVIDER_NAME = "ucenter";

    @Override
    public UCenterFederationProvider create(KeycloakSession session, ComponentModel model) {
        return new UCenterFederationProvider(session, model);
    }

    @Override
    public String getId() {
        return PROVIDER_NAME;
    }

    @Override
    public String getHelpText() {
        return "Migrate users from UCenter database";
    }

    protected static final List<ProviderConfigProperty> CONFIG_PROPERTIES;

    static {
        CONFIG_PROPERTIES = getConfigProps();
    }

    private static List<ProviderConfigProperty> getConfigProps() {
        return ProviderConfigurationBuilder.create()
                .property().name(UCenterConfig.KEY_JDBC_URL)
                .label("JDBC URL")
                .helpText("JDBC URL of UCenter database")
                .defaultValue("jdbc:mysql://localhost:3306/ucenter?useSSL=false&serverTimezone=GMT%2B8&characterEncoding=UTF-8&autoReconnect=true")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_DB_USER)
                .label("Database User")
                .helpText("Database user of UCenter database")
                .defaultValue("root")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_DB_PASS)
                .label("Database Password")
                .helpText("Database password of UCenter database")
                .type(ProviderConfigProperty.PASSWORD)
                .add()
                .property().name(UCenterConfig.KEY_TABLE_PREFIX)
                .label("Table Prefix")
                .helpText("Table prefix of UCenter database")
                .defaultValue("uc_")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_FULL_SYNC)
                .label("Sync Users to UCenter")
                .helpText("以 UCenter 为密码权威源：每次登录验证源端，改密写回失败则报错，不保留本地密码。关闭时仅首次迁移密码。")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_UCENTER_170)
                .label("UCenter version is 1.7.0 or above")
                .helpText("If your UCenter version is 1.7.0 or above, please enable this option.")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_PHONE_NUMBER_ENABLED)
                .label("启用手机号同步")
                .helpText("从 UCenter 1.7.0+ 的 secmobicc/secmobile 字段读取手机号并同步到 phoneNumber 属性")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_PHONE_NUMBER_TRUSTED)
                .label("信任 UCenter 手机号")
                .helpText("开启后，UCenter 1.7.0+ 的手机号视为已验证，未迁移用户可凭短信验证码直接登录。"
                        + "仅在 Discuz 侧绑定手机号必须经过短信验证时开启。"
                        + "同一号码已被其他账户验证时不会重复标记；用户在 Keycloak 解绑或改过的号码不会被写回。默认关闭。")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_PHONE_NUMBER_VERIFIED)
                .label("标记手机号已验证")
                .helpText("未开启「信任 UCenter 手机号」时，仅在 UCenter 密码校验成功后把一致的号码标记为已验证。"
                        + "密码只证明账户归属，不证明号码归属：与「信任 UCenter 手机号」一样，"
                        + "仅在 Discuz 侧绑定手机号必须经过短信验证时开启，否则任何人把他人号码填进自己的 Discuz 账户、"
                        + "用自己的密码登录一次，这个号码就在其账户上算作已验证。")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name(UCenterConfig.KEY_EMAIL_VERIFIED)
                .label("标记邮箱已验证")
                .helpText("将迁移用户的邮箱标记为已验证。UCenter/Discuz 未必验证过邮箱，如需用户在 Keycloak 重新验证请关闭。默认开启以保持历史行为。")
                .defaultValue(true)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .build();
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    /**
     * 保存配置（管理台、管理 REST API、整库 realm 导入）时校验 JDBC URL 与表前缀，规则见 {@link JdbcConfigValidator}
     * <p>
     * 提示只说明哪一项不合规，不回显 URL 或参数值。绕过这里写入的配置由 {@link DbConnectionManager#getInstance} 兜底拒绝。
     */
    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        UCenterConfig config = new UCenterConfig(model);
        String problem = JdbcConfigValidator.findProblem(config.getJdbcUrl(), config.getTablePrefix());
        if (problem != null) {
            throw new ComponentValidationException(problem);
        }
    }


    @Override
    public void init(Config.Scope config) {

    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {

    }

    /**
     * 组件配置更新时，销毁旧配置对应的连接池，避免旧连接与旧密码的池被继续复用
     */
    @Override
    public void onUpdate(KeycloakSession session, RealmModel realm, ComponentModel oldModel, ComponentModel newModel) {
        DbConnectionManager.shutdownInstance(new UCenterConfig(oldModel));
        logger.info("UCenter federation provider updated, old connection pool shut down");
    }

    /**
     * 组件被移除时，销毁其对应的连接池
     */
    @Override
    public void preRemove(KeycloakSession session, RealmModel realm, ComponentModel model) {
        DbConnectionManager.shutdownInstance(new UCenterConfig(model));
        logger.info("UCenter federation provider removed, connection pool shut down");
    }

    @Override
    public void close() {
        DbConnectionManager.shutdownAll();
    }
}
