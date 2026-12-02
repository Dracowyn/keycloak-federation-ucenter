package cn.isekai.keycloak.federation.ucenter;

import io.agroal.api.AgroalDataSource;
import io.agroal.api.AgroalDataSourceListener;
import io.agroal.api.configuration.AgroalConnectionPoolConfiguration.ConnectionValidator;
import io.agroal.api.configuration.AgroalConnectionPoolConfiguration.TransactionRequirement;
import io.agroal.api.configuration.supplier.AgroalConnectionFactoryConfigurationSupplier;
import io.agroal.api.configuration.supplier.AgroalDataSourceConfigurationSupplier;
import io.agroal.api.exceptionsorter.MySQLExceptionSorter;
import io.agroal.api.security.NamePrincipal;
import io.agroal.api.security.SimplePassword;
import io.agroal.api.transaction.TransactionIntegration;
import org.jboss.logging.Logger;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * UCenter 数据库连接池，内部使用 Keycloak 运行时自带的 Agroal 连接池
 * <p>
 * 使用契约：每次 {@link #getConnection()} 返回非 null 连接后，必须恰好调用一次
 * {@link #releaseConnection(Connection)} 归还该连接（通常放在 finally 块中）。
 * 未归还的连接一直占用池容量，池满后 getConnection 等待超时返回 null；关闭后的池也要等借出的连接全部归还才释放。
 * <p>
 * 池不接入任何事务管理器，连接保持自动提交：UCenter 与 Keycloak 不在同一事务，
 * 写回 UCenter 的改密语句依赖自动提交立即生效。
 * <p>
 * JDBC URL 或表前缀不合规（见 {@link JdbcConfigValidator}）时 {@link #getInstance} 返回停用实例：
 * 不建池、不进缓存，getConnection 恒为 null，调用方按「UCenter 不可用」处理。
 *
 * @author dracowyn
 */
public class DbConnectionManager {
    private static final Logger logger = Logger.getLogger(DbConnectionManager.class);
    private static final Map<String, DbConnectionManager> POOLS = new HashMap<>();
    private static final Object POOLS_LOCK = new Object();

    // 固定使用 Connector/J 驱动类，Agroal 直接实例化它建连，不再经 DriverManager 按 URL 挑驱动
    // （Keycloak 自带 H2、PostgreSQL、MariaDB 等驱动）；驱动由 Keycloak 运行时或 providers/ 提供，插件不打包
    private static final String MYSQL_DRIVER_CLASS = "com.mysql.cj.jdbc.Driver";

    // 池上限与原手写池一致：最多 10 个连接同时借出
    private static final int MAX_POOL_SIZE = 10;
    // 不预建、不保底：UCenter 只在登录 / 迁移时访问，空闲期不占用 MySQL 连接
    private static final int MIN_POOL_SIZE = 0;
    private static final int INITIAL_POOL_SIZE = 0;
    // 池满时获取连接的最长等待时间，与原实现一致；超时 getConnection 返回 null
    private static final Duration ACQUISITION_TIMEOUT = Duration.ofSeconds(10);
    // 空闲超过该时长的连接在借出前先校验，剔除被 MySQL wait_timeout 或网络设备断开的连接；
    // 刚归还的热连接不校验，省去每次借用的一次往返
    private static final Duration IDLE_VALIDATION_TIMEOUT = Duration.ofSeconds(30);
    // 校验用 Connection.isValid 的超时（秒），与原实现 isValid(1) 一致
    private static final int VALIDATION_TIMEOUT_SECONDS = 1;
    // 连接最大寿命：远小于 MySQL 默认 wait_timeout（8 小时），连接在被服务端单方面断开前就主动轮换；
    // 到期时空闲连接立即关闭，借出中的连接归还后关闭
    private static final Duration MAX_LIFETIME = Duration.ofMinutes(30);
    // 空闲回收：Agroal 每隔 reapTimeout 巡检一次，关闭空闲超过 reapTimeout 的连接，
    // 所以空闲连接实际在 5～10 分钟之间被回收；最小连接数为 0，访问低谷时可回收到零
    private static final Duration REAP_TIMEOUT = Duration.ofMinutes(5);
    // 建连失败不重试（Agroal 默认重试 1 次并先等 1 秒）：与原实现一致立即返回 null，不拖长登录请求
    private static final int ESTABLISHMENT_RETRY_ATTEMPTS = 0;

    // Keycloak 的 DriverManager 登录超时通常是 0（不限），借连接时建连在请求线程里进行，
    // 建连卡住会一直占着请求线程，读卡住同理。URL 没写这两个参数时补默认值；
    // Connector/J 里 Properties 覆盖 URL 参数，所以只在 URL 没写时才补，URL 写了以 URL 为准
    private static final String CONNECT_TIMEOUT_PROPERTY = "connectTimeout";
    private static final String SOCKET_TIMEOUT_PROPERTY = "socketTimeout";
    // 建连超时 10 秒，与池满时的获取等待时间一致
    private static final int DEFAULT_CONNECT_TIMEOUT_MILLIS = 10_000;
    // 读超时 30 秒：插件的查询都是按索引取单行或读一次表结构，30 秒足够
    private static final int DEFAULT_SOCKET_TIMEOUT_MILLIS = 30_000;

    // 每个限频日志在该时间窗内最多输出一条 ERROR / WARN，其余降为 DEBUG
    private static final Duration LOG_THROTTLE_WINDOW = Duration.ofSeconds(60);
    // 停用实例不进缓存、每次 getInstance 都会新建，配置不合规的 ERROR 只能全局限频
    private static final ThrottledLog INVALID_CONFIG_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);

    // 仅供同包测试替换驱动类，生产代码从不设置；为 null 时加载 Connector/J
    private static volatile Class<? extends Driver> driverClassForTesting;

    private final String jdbcUrl;
    private final String username;
    private final String password;
    // 配置不合规时的说明；不为 null 表示停用实例
    private final String configProblem;
    // 找不到 Connector/J 时为 null，getConnection 返回 null
    private final Class<? extends Driver> driverClass;

    // 连接失败类日志与 Agroal 告警分开限频，互不挤占
    private final ThrottledLog failureLog = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private final ThrottledLog warningLog = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    // 把 Agroal 的告警转进 Keycloak 日志：消息里的 jdbc URL 去掉、不带堆栈；
    // 密码以 SimplePassword 传递（toString 已掩码），不会出现在消息里
    private final AgroalDataSourceListener warningListener = new AgroalDataSourceListener() {
        @Override
        public void onWarning(String message) {
            warningLog.log(Logger.Level.WARN, "UCenter connection pool: " + ThrottledLog.stripJdbcUrls(message), null);
        }

        @Override
        public void onWarning(Throwable throwable) {
            warningLog.log(Logger.Level.WARN, "UCenter connection pool warning: " + ThrottledLog.describe(throwable), null);
        }
    };

    // 保护关闭标记与 Agroal 数据源的创建 / 关闭交接，锁内不做网络 I/O
    private final Object lifecycleLock = new Object();
    private volatile boolean closed;
    // 延迟创建：创建失败不影响 provider 构造，下次借用时重试
    private AgroalDataSource dataSource;
    private boolean dataSourceClosed;
    // 在途借用数：正在获取的与已借出未归还的连接；关闭后降到 0 时才真正关闭 Agroal 数据源
    private final AtomicInteger borrowed = new AtomicInteger();
    // 已交给调用方、尚未归还的连接，按对象同一性登记（IdentityHashMap 不调用连接的 equals / hashCode），
    // 重复归还或归还别处的连接不会把在途计数减坏；访问时以集合自身加锁
    private final Set<Connection> handedOut = Collections.newSetFromMap(new IdentityHashMap<>());

    /**
     * 版本探测失败后的退避窗口：窗口内的探测直接按失败返回，不借连接，也不在 versionCheckLock 上排队等超时。
     * 与 {@link UCenterFederationProvider#CIRCUIT_OPEN_WINDOW} 取同一个值：那是按组件、由任何复核失败触发的熔断，
     * 这里是按连接池、只由版本探测失败触发的退避，共用同一个池的其他组件、熔断打开前已经在排队的请求靠它兜住。
     * 失败只记时刻、不按表前缀缓存，所以「确定的结果按表前缀缓存，失败不缓存」不变。
     */
    static final Duration VERSION_PROBE_BACKOFF = Duration.ofSeconds(30);

    // UCenter版本检测缓存，按表前缀区分（同一jdbcUrl+dbUser下不同前缀互不污染）
    // value：true=1.7.0+（存在secmobicc列），false=旧版本（确认无该列）；缺失=尚未成功探测
    private final ConcurrentHashMap<String, Boolean> versionByPrefix = new ConcurrentHashMap<>();
    private final Object versionCheckLock = new Object();
    // 最近一次版本探测失败的时刻（System.nanoTime）；null 表示没有失败或已被成功、重置清除
    private volatile Long lastProbeFailure;

    private DbConnectionManager(String jdbcUrl, String username, String password) {
        this.jdbcUrl = jdbcUrl;
        this.username = username;
        this.password = password;
        this.configProblem = null;
        this.driverClass = loadDriverClass();
    }

    /**
     * 停用实例：不建池，getConnection 恒为 null
     *
     * @param configProblem 配置不合规的说明
     */
    private DbConnectionManager(String configProblem) {
        this.jdbcUrl = null;
        this.username = null;
        this.password = null;
        this.configProblem = configProblem;
        this.driverClass = null;
    }

    /**
     * 获取指定配置的数据库连接池实例
     * <p>
     * JDBC URL 或表前缀不合规时返回停用实例（不进缓存），并打限频的 ERROR 说明哪一项不合规，不回显 URL。
     *
     * @param config UCenterConfig配置对象
     * @return 数据库连接池实例
     */
    public static DbConnectionManager getInstance(UCenterConfig config) {
        String problem = JdbcConfigValidator.findProblem(config.getJdbcUrl(), config.getTablePrefix());
        if (problem != null) {
            INVALID_CONFIG_LOG.log(Logger.Level.ERROR, "UCenter federation will not query UCenter because its "
                    + "configuration is invalid (" + problem + "); fix it in the admin console", null);
            return new DbConnectionManager(problem);
        }
        String key = buildKey(config);
        synchronized (POOLS_LOCK) {
            DbConnectionManager pool = POOLS.get(key);
            if (pool == null || pool.closed) {
                pool = new DbConnectionManager(config.getJdbcUrl(), config.getDbUser(), config.getDbPass());
                POOLS.put(key, pool);
            }
            return pool;
        }
    }

    /**
     * 测试替身入口：替换驱动类，传 null 恢复为 Connector/J；只影响之后新建的实例
     *
     * @param driverClass 测试驱动类
     */
    static void useDriverClassForTesting(Class<? extends Driver> driverClass) {
        driverClassForTesting = driverClass;
    }

    /**
     * 加载驱动类（类初始化时 Connector/J 会注册到 DriverManager，这里只要 Class 对象交给 Agroal）
     *
     * @return 驱动类，找不到时返回 null
     */
    private static Class<? extends Driver> loadDriverClass() {
        Class<? extends Driver> override = driverClassForTesting;
        if (override != null) {
            return override;
        }
        try {
            return Class.forName(MYSQL_DRIVER_CLASS).asSubclass(Driver.class);
        } catch (ClassNotFoundException | LinkageError | ClassCastException e) {
            // 由 getConnection 打限频的 ERROR，这里不重复记录
            return null;
        }
    }

    /**
     * 构造连接池缓存key
     * <p>
     * 用 NUL 字符分隔 jdbcUrl、dbUser 与密码的 SHA-256 摘要三段，避免裸拼接时的边界串拼碰撞；
     * 纳入密码摘要可保证管理员改密后不会复用旧池（旧密码连接已失效）。
     *
     * @param config UCenterConfig配置对象
     * @return 缓存key
     */
    private static String buildKey(UCenterConfig config) {
        String pass = config.getDbPass() == null ? "" : config.getDbPass();
        // 用 NUL 字符分隔，jdbcUrl/dbUser 中不可能出现该字符，杜绝边界串拼碰撞
        return config.getJdbcUrl() + "\0" + config.getDbUser() + "\0" + sha256Hex(pass);
    }

    /**
     * 计算字符串的 SHA-256 十六进制摘要
     *
     * @param input 待摘要的字符串
     * @return 小写十六进制摘要
     */
    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            // SHA-256为JDK标准算法，正常环境不会发生；降级为原文以保证key仍可用
            logger.error("SHA-256 algorithm not available", e);
            return input;
        }
    }

    /**
     * 获取数据库连接
     * <p>
     * 返回非 null 连接时，调用方必须在用完后调用 {@link #releaseConnection(Connection)} 归还。
     *
     * @return 数据库连接；配置不合规、找不到驱动、池已关闭、建连失败或等待超时返回null
     */
    public Connection getConnection() {
        if (configProblem != null) {
            // 不合规的原因已在 getInstance 打过限频 ERROR
            logger.debug("UCenter connection refused: invalid federation configuration");
            return null;
        }
        if (driverClass == null) {
            failureLog.log(Logger.Level.ERROR, "MySQL Connector/J (" + MYSQL_DRIVER_CLASS + ") is not on Keycloak's "
                    + "class path; put the mysql-connector-j JAR into Keycloak's providers/ directory and restart Keycloak", null);
            return null;
        }
        // 先登记在途借用再检查关闭标记，与 shutdown「先置关闭标记再看在途数」配对：
        // 两边至少一方能看到对方，关闭后要么这里返回 null，要么由这里的收尾关闭数据源
        borrowed.incrementAndGet();
        boolean delivered = false;
        Connection connection = null;
        try {
            if (closed) {
                return null;
            }
            AgroalDataSource source = dataSource();
            if (source == null) {
                return null;
            }
            connection = source.getConnection();
            if (closed) {
                // 借用期间池被关闭：不登记、不交出，连接在 finally 中归还给 Agroal，在途计数只减这一次
                return null;
            }
            synchronized (handedOut) {
                handedOut.add(connection);
            }
            delivered = true;
            return connection;
        } catch (SQLException | RuntimeException e) {
            // SQLException：池满等待超时、建连失败、等待中被中断（Agroal 会恢复中断标志）；
            // RuntimeException：Agroal 创建数据源或实例化驱动失败
            failureLog.log(Logger.Level.ERROR, "Failed to get a UCenter database connection", e);
            return null;
        } finally {
            if (!delivered) {
                try {
                    closeQuietly(connection);
                } finally {
                    endBorrow();
                }
            }
        }
    }

    /**
     * 取得（必要时创建）Agroal 数据源
     *
     * @return Agroal 数据源，池已关闭时返回 null
     * @throws SQLException 创建数据源失败
     */
    private AgroalDataSource dataSource() throws SQLException {
        synchronized (lifecycleLock) {
            if (closed) {
                return null;
            }
            if (dataSource == null) {
                // 初始连接数为 0，创建只构造池对象并实例化驱动，不建立网络连接。
                // AgroalDataSource.from 用 agroal-api 自身的类加载器做 ServiceLoader 查找并按类名兜底，
                // 不依赖插件类加载器或线程上下文类加载器
                dataSource = AgroalDataSource.from(buildConfiguration(), warningListener);
                logger.info("UCenter connection pool created: " + dataSource.getClass().getName()
                        + ", max " + MAX_POOL_SIZE + " connections");
            }
            return dataSource;
        }
    }

    /**
     * 构造 Agroal 数据源配置
     *
     * @return 数据源配置
     */
    private AgroalDataSourceConfigurationSupplier buildConfiguration() {
        AgroalConnectionFactoryConfigurationSupplier factory = new AgroalConnectionFactoryConfigurationSupplier()
                .jdbcUrl(jdbcUrl)
                // 传驱动类：Agroal 用无参构造器实例化后直接 driver.connect(jdbcUrl, properties) 建连，
                // 不经 DriverManager，别的驱动无法接手这个 URL
                .connectionProviderClass(driverClass)
                // 写回 UCenter 的改密语句依赖自动提交，关掉会静默丢写
                .autoCommit(true)
                // Agroal 会把登录超时写进 JVM 全局的 DriverManager.setLoginTimeout；
                // 沿用当前全局值，避免改动 Keycloak 自身数据源等其他 JDBC 使用方的行为
                .loginTimeout(Duration.ofSeconds(DriverManager.getLoginTimeout()));
        // 按原样大小写比较：Connector/J 9.7.0 的 PropertyKey.normalizeCase 只归一化 user、password、host 等少数键，
        // connectTimeout / socketTimeout 只认这个写法。URL 写成 connecttimeout 等其他大小写时驱动会忽略它，
        // 这里照样补默认值，不会盖掉任何生效的设置
        Set<String> urlParameters = JdbcConfigValidator.parameterNames(jdbcUrl);
        if (!urlParameters.contains(CONNECT_TIMEOUT_PROPERTY)) {
            factory.jdbcProperty(CONNECT_TIMEOUT_PROPERTY, String.valueOf(DEFAULT_CONNECT_TIMEOUT_MILLIS));
        }
        if (!urlParameters.contains(SOCKET_TIMEOUT_PROPERTY)) {
            factory.jdbcProperty(SOCKET_TIMEOUT_PROPERTY, String.valueOf(DEFAULT_SOCKET_TIMEOUT_MILLIS));
        }
        if (username != null) {
            factory.principal(new NamePrincipal(username));
        }
        if (password != null) {
            factory.credential(new SimplePassword(password));
        }

        AgroalDataSourceConfigurationSupplier configuration = new AgroalDataSourceConfigurationSupplier();
        configuration.connectionPoolConfiguration()
                .connectionFactoryConfiguration(factory)
                .maxSize(MAX_POOL_SIZE)
                .minSize(MIN_POOL_SIZE)
                .initialSize(INITIAL_POOL_SIZE)
                .acquisitionTimeout(ACQUISITION_TIMEOUT)
                .establishmentRetryAttempts(ESTABLISHMENT_RETRY_ATTEMPTS)
                .connectionValidator(ConnectionValidator.defaultValidatorWithTimeout(VALIDATION_TIMEOUT_SECONDS))
                .idleValidationTimeout(IDLE_VALIDATION_TIMEOUT)
                .maxLifetime(MAX_LIFETIME)
                .reapTimeout(REAP_TIMEOUT)
                // 连接上抛出致命错误（SQLState 08 开头的通信错误、1045 拒绝访问等）时 Agroal 立即把它标记为待销毁，
                // 归还时直接关闭而不放回池里，避免 MySQL 重启或网络闪断后坏连接被继续借出
                .exceptionSorter(new MySQLExceptionSorter())
                // 不接入任何事务管理器：连接若被 Keycloak 的 JTA 事务登记，自动提交会被关闭
                .transactionIntegration(TransactionIntegration.none())
                .transactionRequirement(TransactionRequirement.OFF)
                .recoveryEnable(false);
        return configuration;
    }

    /**
     * 释放数据库连接到连接池
     * <p>
     * 与 {@link #getConnection()} 成对：传入非 null 连接时归还给 Agroal（即 close），
     * 池已关闭且这是最后一个借出的连接时随之关闭数据源；传入 null 时无操作（对应 getConnection 返回 null 的场景）。
     * 同一连接重复归还、或归还不是本池交出的连接时照常 close，但不改动在途计数，并打一条 WARN。
     *
     * @param connection 要释放的连接
     */
    public void releaseConnection(Connection connection) {
        if (connection == null) {
            return;
        }
        boolean registered;
        synchronized (handedOut) {
            registered = handedOut.remove(connection);
        }
        try {
            closeQuietly(connection);
        } finally {
            if (registered) {
                endBorrow();
            } else {
                logger.warn("UCenter connection pool: a connection that was already released, or was not handed out "
                        + "by this pool, was released again; it was closed without changing the in-flight count");
            }
        }
    }

    /**
     * 结束一次在途借用；池已关闭且已无在途借用时关闭数据源
     */
    private void endBorrow() {
        if (borrowed.decrementAndGet() == 0 && closed) {
            closeDataSource();
        }
    }

    /**
     * 静默关闭连接，关闭过程中的异常只记限频日志
     *
     * @param connection 待关闭的连接
     */
    private void closeQuietly(Connection connection) {
        if (connection == null) {
            return;
        }
        try {
            connection.close();
        } catch (SQLException e) {
            failureLog.log(Logger.Level.ERROR, "Error closing a UCenter connection", e);
        }
    }

    /**
     * 关闭连接池
     * <p>
     * 关闭状态不可逆，之后 getConnection 一律返回 null。已借出的连接继续由调用方使用，
     * 最后一个连接归还时才关闭 Agroal 数据源（连同其空闲连接）；没有借出的连接时立即关闭。
     */
    public void shutdown() {
        markClosed();
        closeIfIdle();
    }

    private void markClosed() {
        synchronized (lifecycleLock) {
            closed = true;
        }
    }

    private void closeIfIdle() {
        if (borrowed.get() == 0) {
            closeDataSource();
        }
    }

    /**
     * 关闭 Agroal 数据源，幂等；JDBC 关闭在锁外执行
     */
    private void closeDataSource() {
        AgroalDataSource source;
        synchronized (lifecycleLock) {
            if (dataSourceClosed) {
                return;
            }
            dataSourceClosed = true;
            source = dataSource;
        }
        if (source == null) {
            return;
        }
        try {
            source.close();
        } catch (RuntimeException e) {
            failureLog.log(Logger.Level.ERROR, "Error closing UCenter connection pool", e);
        }
    }

    /**
     * 关闭并移除指定配置对应的连接池实例
     *
     * @param config UCenterConfig配置对象
     */
    public static void shutdownInstance(UCenterConfig config) {
        DbConnectionManager pool;
        synchronized (POOLS_LOCK) {
            pool = POOLS.remove(buildKey(config));
            if (pool != null) {
                pool.markClosed();
            }
        }
        if (pool != null) {
            pool.closeIfIdle();
        }
    }

    /**
     * 关闭并清空所有连接池实例
     */
    public static void shutdownAll() {
        List<DbConnectionManager> pools;
        synchronized (POOLS_LOCK) {
            pools = new ArrayList<>(POOLS.values());
            for (DbConnectionManager pool : pools) {
                pool.markClosed();
            }
            POOLS.clear();
        }
        // 先原子移除旧池，再在锁外关闭 JDBC 连接，避免阻塞新池创建或误删新池
        for (DbConnectionManager pool : pools) {
            pool.closeIfIdle();
        }
    }

    /**
     * 检测是否为 UCenter 1.7.0+ 版本（通过检测 secmobicc 字段是否存在）
     * 结果按表前缀缓存，只有真正查到元数据的结果才会缓存；探测失败不缓存。
     * 失败后 {@link #VERSION_PROBE_BACKOFF} 内的探测直接按失败返回，不借连接；过了窗口再重试。
     *
     * @param tablePrefix 表前缀
     * @return true 如果是 1.7.0+，false 否则（含停用实例、探测失败与失败退避期内）
     */
    public boolean detectUCenter170(String tablePrefix) {
        // ConcurrentHashMap不允许null key，前缀为null时归一化为空串
        String prefixKey = tablePrefix == null ? "" : tablePrefix;

        // 双重检查锁模式：先无锁读缓存
        Boolean cached = versionByPrefix.get(prefixKey);
        if (cached != null) {
            return cached;
        }
        if (inProbeBackoff()) {
            return false;
        }
        synchronized (versionCheckLock) {
            cached = versionByPrefix.get(prefixKey);
            if (cached != null) {
                return cached;
            }
            // 排队等锁期间，持锁的线程可能刚探测失败：已经排着队的线程同样立即返回，不再各等一次超时
            if (inProbeBackoff()) {
                return false;
            }
            Boolean detected = performVersionDetection(prefixKey);
            if (detected == null) {
                // 探测失败：本次降级为旧版本模式返回，不写缓存，退避窗口过后重试
                lastProbeFailure = System.nanoTime();
                return false;
            }
            lastProbeFailure = null;
            versionByPrefix.put(prefixKey, detected);
            logger.info("UCenter version detected: " +
                    (detected ? "1.7.0+" : "< 1.7.0"));
            return detected;
        }
    }

    /**
     * @return 是否处在上一次版本探测失败后的退避窗口内
     */
    private boolean inProbeBackoff() {
        Long failedAt = lastProbeFailure;
        return failedAt != null && System.nanoTime() - failedAt < VERSION_PROBE_BACKOFF.toNanos();
    }

    /**
     * 让版本探测的失败退避立即过期；仅供测试，免得等满窗口。
     */
    void expireVersionProbeBackoffForTesting() {
        lastProbeFailure = null;
    }

    /**
     * 执行实际的版本检测逻辑
     * <p>
     * 只在连接的当前库里找表：catalog 传 null 时 Connector/J 默认（nullDatabaseMeansCurrent=false）会搜所有库，
     * 同一实例上别的库里有 1.7.0 结构的同名表就会误判；表名、列名里的 _ 与 % 是 LIKE 通配符，按驱动给的转义符转义。
     *
     * @param tablePrefix 表前缀
     * @return true=存在secmobicc列，false=确认无该列，null=探测失败（不应缓存）
     */
    private Boolean performVersionDetection(String tablePrefix) {
        Connection conn = null;
        try {
            conn = getConnection();
            if (conn == null) {
                // 拿不到连接的原因已由 getConnection 记录（限频）
                logger.debug("Cannot detect UCenter version: no connection, will retry next time");
                return null; // 探测失败，不缓存
            }
            String catalog = conn.getCatalog();
            if (catalog == null || catalog.isEmpty()) {
                // URL 校验要求写明数据库名，正常不会走到这里；没有当前库时不退回到搜索全部库
                failureLog.log(Logger.Level.WARN,
                        "Cannot detect UCenter version: the connection has no current database, will retry next time", null);
                return null;
            }

            // 使用 DatabaseMetaData 检测 secmobicc 列是否存在
            DatabaseMetaData metaData = conn.getMetaData();
            String escape = metaData.getSearchStringEscape();
            String tablePattern = escapeSearchPattern(tablePrefix + "members", escape);
            String columnPattern = escapeSearchPattern("secmobicc", escape);
            try (ResultSet columns = metaData.getColumns(catalog, null, tablePattern, columnPattern)) {
                if (columns.next()) {
                    // 找到 secmobicc 列，说明是 1.7.0+
                    return Boolean.TRUE;
                }
            }

            return Boolean.FALSE; // 没有找到 secmobicc 列，确认为旧版本

        } catch (SQLException | RuntimeException e) {
            failureLog.log(Logger.Level.WARN, "Error detecting UCenter version, will retry next time", e);
            return null; // 探测失败，不缓存
        } finally {
            if (conn != null) {
                releaseConnection(conn);
            }
        }
    }

    /**
     * 转义元数据查询模式里的通配符，使名称按字面匹配
     *
     * @param name   表名或列名
     * @param escape 驱动的转义符（{@link DatabaseMetaData#getSearchStringEscape()}），为空时无法转义，原样返回
     * @return 可作为模式参数的名称
     */
    private static String escapeSearchPattern(String name, String escape) {
        if (escape == null || escape.isEmpty()) {
            return name;
        }
        return name.replace(escape, escape + escape)
                .replace("_", escape + "_")
                .replace("%", escape + "%");
    }

    /**
     * 手动重置版本检测缓存（用于测试或配置更改），清空所有前缀的缓存结果
     */
    public void resetVersionCache() {
        synchronized (versionCheckLock) {
            versionByPrefix.clear();
            lastProbeFailure = null;
            logger.info("UCenter version cache reset");
        }
    }

    /**
     * UCenter 版本的三态探测结果
     */
    public enum UCenterVersion {
        /** 有 secmobicc 列，UCenter 1.7.0+ */
        UCENTER_170,
        /** 查到元数据且没有 secmobicc 列，确认为旧版本 */
        LEGACY,
        /** 探测失败（拿不到连接、查询出错、停用实例），不能当成旧版本 */
        UNKNOWN
    }

    /**
     * 与 {@link #detectUCenter170(String)} 相同的探测与缓存，但区分「确认旧版本」与「探测失败」
     *
     * @param tablePrefix 表前缀
     * @return 三态探测结果
     */
    public UCenterVersion probeUCenterVersion(String tablePrefix) {
        if (detectUCenter170(tablePrefix)) {
            return UCenterVersion.UCENTER_170;
        }
        // detectUCenter170 只缓存确定的结果：缓存里是 false 才是确认的旧版本，没有缓存就是探测失败
        return cachedUCenterVersion(tablePrefix);
    }

    /**
     * 只读已缓存的版本，不探测、不借连接
     *
     * @param tablePrefix 表前缀
     * @return 缓存里确定的结果；还没有确定的结果时为 {@link UCenterVersion#UNKNOWN}
     */
    public UCenterVersion cachedUCenterVersion(String tablePrefix) {
        Boolean cached = versionByPrefix.get(tablePrefix == null ? "" : tablePrefix);
        if (cached == null) {
            return UCenterVersion.UNKNOWN;
        }
        return cached ? UCenterVersion.UCENTER_170 : UCenterVersion.LEGACY;
    }
}
