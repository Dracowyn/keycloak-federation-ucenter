package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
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
        return new UCenterFederationProvider(session, model, this);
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
                .property().name("jdbc-url")
                .label("JDBC URL")
                .helpText("JDBC URL of UCenter database")
                .defaultValue("jdbc:mysql://localhost:3306/ucenter?useSSL=false&serverTimezone=GMT%2B8&characterEncoding=UTF-8&autoReconnect=true")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property().name("db-user")
                .label("Database User")
                .helpText("Database user of UCenter database")
                .defaultValue("root")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property().name("db-pass")
                .label("Database Password")
                .helpText("Database password of UCenter database")
                .type(ProviderConfigProperty.PASSWORD)
                .add()
                .property().name("table-prefix")
                .label("Table Prefix")
                .helpText("Table prefix of UCenter database")
                .defaultValue("uc_")
                .type(ProviderConfigProperty.STRING_TYPE)
                .add()
                .property().name("full-sync")
                .label("Sync Users to UCenter")
                .helpText("If enabled, users will be synced to UCenter database")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name("ucenter-170")
                .label("UCenter version is 1.7.0 or above")
                .helpText("If your UCenter version is 1.7.0 or above, please enable this option.")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name("phone-number-enabled")
                .label("启用手机号同步")
                .helpText("从 UCenter 1.7.0+ 的 secmobicc/secmobile 字段读取手机号并同步到 phoneNumber 属性")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name("phone-number-verified")
                .label("标记手机号已验证")
                .helpText("将同步的手机号标记为已验证状态（设置 phoneNumberVerified 属性为 true）。手机号直登（短信/手机号+密码）依赖已验证标记，关闭后未迁移用户无法通过手机号登录。")
                .defaultValue(false)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .add()
                .property().name("email-verified")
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
