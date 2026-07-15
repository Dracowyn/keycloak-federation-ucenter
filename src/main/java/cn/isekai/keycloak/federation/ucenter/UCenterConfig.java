package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.representations.idm.ComponentRepresentation;

public class UCenterConfig {
    private static final Logger logger = Logger.getLogger(UCenterFederationProvider.class);
    protected MultivaluedHashMap<String, String> config;

    public String jdbcUrl;
    public String dbUser;
    public String dbPass;
    public String tablePrefix;
    public boolean fullSync;
    public boolean ucenter170;
    public boolean phoneNumberEnabled;
    public boolean phoneNumberVerified;
    public boolean emailVerified;
    
    private Boolean autoDetectedVersion = null;

    public UCenterConfig(ComponentModel componentModel) {
        this.config = componentModel.getConfig();
        this.initialize();
    }

    public UCenterConfig(ComponentRepresentation componentRepresentation) {
        this.config = componentRepresentation.getConfig();
        this.initialize();
    }

    protected MultivaluedHashMap<String, String> getConfig() {
        return config;
    }

    protected void initialize() {
        this.jdbcUrl = config.getFirst("jdbc-url");
        this.dbUser = config.getFirst("db-user");
        this.dbPass = config.getFirst("db-pass");
        this.tablePrefix = config.getFirst("table-prefix");
        this.fullSync = Boolean.parseBoolean(config.getFirst("full-sync"));
        this.ucenter170 = Boolean.parseBoolean(config.getFirst("ucenter-170"));
        this.phoneNumberEnabled = Boolean.parseBoolean(config.getFirst("phone-number-enabled"));
        this.phoneNumberVerified = Boolean.parseBoolean(config.getFirst("phone-number-verified"));
        // 既有部署的组件配置中没有该键，未配置时默认 true 以保持历史行为
        String emailVerifiedRaw = config.getFirst("email-verified");
        this.emailVerified = emailVerifiedRaw == null || Boolean.parseBoolean(emailVerifiedRaw);
    }

    /**
     * 获取DataSource名
     *
     * @return DataSourceName
     */
    public String getJdbcUrl() {
        return this.jdbcUrl;
    }

    public String getDbUser() {
        return this.dbUser;
    }

    public String getDbPass() {
        return this.dbPass;
    }

    /**
     * 获取表前缀
     *
     * @return 表前缀
     */
    public String getTablePrefix() {
        return this.tablePrefix;
    }

    /**
     * 获取完全同步模式的开启状态
     *
     * @return 是否开启完全同步模式
     */
    public boolean getFullSyncEnabled() {
        return this.fullSync;
    }

    /**
     * 获取完整表名
     *
     * @param tableName 原表名
     * @return 带前缀的表名
     */
    public String getTable(String tableName) {
        return this.getTablePrefix() + tableName;
    }

    /**
     * 获取UCenter版本是否为1.7.0或以上（自动检测版本）
     * 优先使用自动检测结果，回退到手动配置
     * 
     * @param connectionManager 数据库连接管理器（用于自动检测）
     * @return 是否为1.7.0或以上
     */
    public boolean getUcenter170(DbConnectionManager connectionManager) {
        // 如果已经检测过，直接返回缓存结果
        if (autoDetectedVersion != null) {
            return autoDetectedVersion;
        }
        
        // 如果手动配置为 true，优先使用手动配置
        if (ucenter170) {
            autoDetectedVersion = true;
            return true;
        }
        
        // 否则执行自动检测
        autoDetectedVersion = connectionManager.detectUCenter170(tablePrefix);
        
        if (autoDetectedVersion != ucenter170) {
            logger.info("UCenter version auto-detected as " + 
                (autoDetectedVersion ? "1.7.0+" : "< 1.7.0") + 
                ", manual config was: " + ucenter170);
        }
        
        return autoDetectedVersion;
    }
    
    /**
     * 获取UCenter版本是否为1.7.0或以上（手动配置）
     * 
     * @deprecated 使用 getUcenter170(DbConnectionManager) 代替，支持自动版本检测
     * @return 是否为1.7.0或以上
     */
    @Deprecated
    public boolean getUcenter170() {
        return this.ucenter170;
    }
    
    /**
     * 获取是否启用手机号同步
     * 
     * @return 是否启用手机号同步
     */
    public boolean getPhoneNumberEnabled() {
        return this.phoneNumberEnabled;
    }
    
    /**
     * 获取是否标记手机号已验证
     *
     * @return 是否标记手机号已验证
     */
    public boolean getPhoneNumberVerified() {
        return this.phoneNumberVerified;
    }

    /**
     * 获取是否将迁移用户的邮箱标记为已验证
     *
     * @return 是否标记邮箱已验证
     */
    public boolean getEmailVerified() {
        return this.emailVerified;
    }
}
