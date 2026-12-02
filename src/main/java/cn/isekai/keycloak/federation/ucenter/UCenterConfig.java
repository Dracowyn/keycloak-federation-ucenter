package cn.isekai.keycloak.federation.ucenter;

import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.representations.idm.ComponentRepresentation;

public class UCenterConfig {
    // 配置键名，Factory 的管理台字段与这里必须引用同一份常量
    public static final String KEY_JDBC_URL = "jdbc-url";
    public static final String KEY_DB_USER = "db-user";
    public static final String KEY_DB_PASS = "db-pass";
    public static final String KEY_TABLE_PREFIX = "table-prefix";
    public static final String KEY_FULL_SYNC = "full-sync";
    public static final String KEY_UCENTER_170 = "ucenter-170";
    public static final String KEY_PHONE_NUMBER_ENABLED = "phone-number-enabled";
    public static final String KEY_PHONE_NUMBER_TRUSTED = "phone-number-trusted";
    public static final String KEY_PHONE_NUMBER_VERIFIED = "phone-number-verified";
    public static final String KEY_EMAIL_VERIFIED = "email-verified";

    private final String jdbcUrl;
    private final String dbUser;
    private final String dbPass;
    private final String tablePrefix;
    private final boolean fullSync;
    private final boolean ucenter170;
    private final boolean phoneNumberEnabled;
    private final boolean phoneNumberVerified;
    private final boolean phoneNumberTrusted;
    private final boolean emailVerified;

    public UCenterConfig(ComponentModel componentModel) {
        this(componentModel.getConfig());
    }

    public UCenterConfig(ComponentRepresentation componentRepresentation) {
        this(componentRepresentation.getConfig());
    }

    private UCenterConfig(MultivaluedHashMap<String, String> config) {
        this.jdbcUrl = config.getFirst(KEY_JDBC_URL);
        this.dbUser = config.getFirst(KEY_DB_USER);
        this.dbPass = config.getFirst(KEY_DB_PASS);
        this.tablePrefix = config.getFirst(KEY_TABLE_PREFIX);
        this.fullSync = booleanValue(config, KEY_FULL_SYNC, false);
        this.ucenter170 = booleanValue(config, KEY_UCENTER_170, false);
        this.phoneNumberEnabled = booleanValue(config, KEY_PHONE_NUMBER_ENABLED, false);
        this.phoneNumberVerified = booleanValue(config, KEY_PHONE_NUMBER_VERIFIED, false);
        // 默认关闭：配置中没有该键视为未开启，既有部署升级后行为不变（与管理台默认值一致）
        this.phoneNumberTrusted = booleanValue(config, KEY_PHONE_NUMBER_TRUSTED, false);
        // 既有部署的组件配置中没有该键，未配置时默认 true 以保持历史行为
        this.emailVerified = booleanValue(config, KEY_EMAIL_VERIFIED, true);
    }

    /**
     * 读取布尔配置：缺省值与 {@link Boolean#parseBoolean(String)} 的解析规则一致。
     *
     * @param config       组件配置
     * @param key          配置键
     * @param defaultValue 配置缺失时的值
     * @return 解析后的布尔值
     */
    private static boolean booleanValue(MultivaluedHashMap<String, String> config, String key, boolean defaultValue) {
        String raw = config.getFirst(key);
        return raw == null ? defaultValue : Boolean.parseBoolean(raw);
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
     * 获取 UCenter 版本：手动配置为 1.7.0+ 时直接采用，否则自动探测。
     * 探测失败返回 {@link DbConnectionManager.UCenterVersion#UNKNOWN}，调用方不能把它当成旧版本；
     * 确定的结果由 {@link DbConnectionManager} 按表前缀缓存，失败不缓存，下次调用重试。
     *
     * @param connectionManager 数据库连接管理器（用于自动检测）
     * @return 三态版本
     */
    public DbConnectionManager.UCenterVersion getUcenterVersion(DbConnectionManager connectionManager) {
        if (ucenter170) {
            return DbConnectionManager.UCenterVersion.UCENTER_170;
        }
        // 探测到的版本由 DbConnectionManager 在首次确定时记一条 INFO，这里每个会话都会调用，不再重复输出
        return connectionManager.probeUCenterVersion(tablePrefix);
    }

    /**
     * 只取已经确定的 UCenter 版本，不探测、不借连接：手动配置为 1.7.0+ 时直接采用，否则读 {@link DbConnectionManager} 的缓存。
     *
     * @param connectionManager 数据库连接管理器
     * @return 已确定的版本；还没有确定的结果时为 {@link DbConnectionManager.UCenterVersion#UNKNOWN}
     */
    public DbConnectionManager.UCenterVersion getCachedUcenterVersion(DbConnectionManager connectionManager) {
        if (ucenter170) {
            return DbConnectionManager.UCenterVersion.UCENTER_170;
        }
        return connectionManager.cachedUCenterVersion(tablePrefix);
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
     * 获取是否信任 UCenter 手机号（视为已验证），默认关闭。仅在开启手机号同步且为 UCenter 1.7.0+ 时生效。
     *
     * @return 是否信任 UCenter 手机号
     */
    public boolean getPhoneNumberTrusted() {
        return this.phoneNumberTrusted;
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
