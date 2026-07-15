package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * 简单的数据库连接池实现
 * <p>
 * 使用契约：每次 {@link #getConnection()} 返回非 null 连接后，必须恰好调用一次
 * {@link #releaseConnection(Connection)} 归还该连接（通常放在 finally 块中）。
 * 连接的并发签出总数由信号量限制，未成对归还会导致许可泄漏、后续 getConnection 超时返回 null。
 *
 * @author dracowyn
 */
public class DbConnectionManager {
    private static final Logger logger = Logger.getLogger(DbConnectionManager.class);
    private static final ConcurrentHashMap<String, DbConnectionManager> POOLS = new ConcurrentHashMap<>();

    // 获取连接许可的最长等待时间（秒）
    private static final long ACQUIRE_TIMEOUT_SECONDS = 10;

    private final LinkedBlockingQueue<Connection> availableConnections;
    // 限制并发签出的连接总数（含新建连接），与空闲队列容量共同构成池上限
    private final Semaphore permits;
    private final String jdbcUrl;
    private final String username;
    private final String password;

    // UCenter版本检测缓存，按表前缀区分（同一jdbcUrl+dbUser下不同前缀互不污染）
    // value：true=1.7.0+（存在secmobicc列），false=旧版本（确认无该列）；缺失=尚未成功探测
    private final ConcurrentHashMap<String, Boolean> versionByPrefix = new ConcurrentHashMap<>();
    private final Object versionCheckLock = new Object();

    private DbConnectionManager(String jdbcUrl, String username, String password, int maxPoolSize) {
        this.jdbcUrl = jdbcUrl;
        this.username = username;
        this.password = password;
        this.availableConnections = new LinkedBlockingQueue<>(maxPoolSize);
        this.permits = new Semaphore(maxPoolSize);

        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            logger.error("MySQL JDBC driver not found", e);
        }
    }

    /**
     * 获取指定配置的数据库连接池实例
     *
     * @param config UCenterConfig配置对象
     * @return 数据库连接池实例
     */
    public static DbConnectionManager getInstance(UCenterConfig config) {
        String key = buildKey(config);
        return POOLS.computeIfAbsent(key, k -> new DbConnectionManager(
                config.getJdbcUrl(), config.getDbUser(), config.getDbPass(), 10));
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
     * 返回非 null 连接时随连接持有一个许可，调用方必须在用完后调用
     * {@link #releaseConnection(Connection)} 归还以释放该许可。
     *
     * @return 数据库连接，如果获取失败返回null
     */
    public Connection getConnection() {
        boolean acquired;
        try {
            acquired = permits.tryAcquire(ACQUIRE_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            // 恢复中断标志，交由上层感知中断
            Thread.currentThread().interrupt();
            return null;
        }
        if (!acquired) {
            logger.error("Timed out waiting for a database connection permit, pool is exhausted");
            return null;
        }

        // 已获得许可：只有成功交出连接才保留许可，其余返回null的路径必须释放许可
        boolean handedOut = false;
        try {
            Connection connection = availableConnections.poll();

            // 校验从池中取出的连接是否仍然可用（能检测到被MySQL wait_timeout服务端关闭的失效连接），
            // 不可用则关闭并丢弃，避免拿到已失效的连接
            if (connection != null && !isUsable(connection)) {
                closeQuietly(connection);
                connection = null;
            }

            if (connection == null) {
                try {
                    connection = createNewConnection();
                } catch (Exception e) {
                    logger.error("Error creating new connection", e);
                    return null;
                }
            }

            handedOut = true;
            return connection;
        } finally {
            if (!handedOut) {
                permits.release();
            }
        }
    }

    /**
     * 校验连接是否可用（未关闭且通过有效性检查）
     *
     * @param connection 待校验的连接
     * @return 可用返回true，否则返回false
     */
    private boolean isUsable(Connection connection) {
        try {
            return !connection.isClosed() && connection.isValid(1);
        } catch (SQLException e) {
            logger.error("Error checking connection state", e);
            return false;
        }
    }

    /**
     * 释放数据库连接到连接池
     * <p>
     * 与 {@link #getConnection()} 成对：传入非 null 连接时，无论走归还入队、池满关闭还是异常关闭路径，
     * 都恰好释放一次许可；传入 null 时不释放许可（对应 getConnection 返回 null、未持有许可的场景）。
     *
     * @param connection 要释放的连接
     */
    public void releaseConnection(Connection connection) {
        if (connection == null) {
            return;
        }
        try {
            if (connection.isClosed()) {
                return;
            }
            // 队列容量即为maxPoolSize，offer失败说明池已满，直接关闭连接避免泄漏
            if (!availableConnections.offer(connection)) {
                connection.close();
            }
        } catch (SQLException e) {
            logger.error("Error releasing connection to pool", e);
            closeQuietly(connection);
        } finally {
            // 非null连接的所有路径都在此恰好释放一次许可
            permits.release();
        }
    }

    /**
     * 静默关闭连接，忽略关闭过程中抛出的异常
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
            logger.error("Error closing connection", e);
        }
    }

    /**
     * 创建新的数据库连接
     *
     * @return 新创建的数据库连接
     */
    private Connection createNewConnection() {
        try {
            return DriverManager.getConnection(jdbcUrl, username, password);
        } catch (SQLException e) {
            logger.error("Failed to create new database connection", e);
            throw new RuntimeException("Cannot connect to database", e);
        }
    }

    /**
     * 关闭所有连接池中的连接
     * <p>
     * 只关闭当前空闲队列里的连接；在 shutdown 之前已被取走的连接仍会经
     * {@link #releaseConnection(Connection)} 走关闭/回收路径，这里不做额外处理。
     */
    public void shutdown() {
        Connection conn;
        while ((conn = availableConnections.poll()) != null) {
            try {
                conn.close();
            } catch (SQLException e) {
                logger.error("Error closing connection during shutdown", e);
            }
        }
    }

    /**
     * 关闭并移除指定配置对应的连接池实例
     *
     * @param config UCenterConfig配置对象
     */
    public static void shutdownInstance(UCenterConfig config) {
        DbConnectionManager pool = POOLS.remove(buildKey(config));
        if (pool != null) {
            pool.shutdown();
        }
    }

    /**
     * 关闭并清空所有连接池实例
     */
    public static void shutdownAll() {
        for (DbConnectionManager pool : POOLS.values()) {
            pool.shutdown();
        }
        POOLS.clear();
    }

    /**
     * 检测是否为 UCenter 1.7.0+ 版本（通过检测 secmobicc 字段是否存在）
     * 结果按表前缀缓存，只有真正查到元数据的结果才会缓存；探测失败不缓存，下次调用重试
     *
     * @param tablePrefix 表前缀
     * @return true 如果是 1.7.0+，false 否则
     */
    public boolean detectUCenter170(String tablePrefix) {
        // ConcurrentHashMap不允许null key，前缀为null时归一化为空串
        String prefixKey = tablePrefix == null ? "" : tablePrefix;

        // 双重检查锁模式：先无锁读缓存
        Boolean cached = versionByPrefix.get(prefixKey);
        if (cached != null) {
            return cached;
        }
        synchronized (versionCheckLock) {
            cached = versionByPrefix.get(prefixKey);
            if (cached != null) {
                return cached;
            }
            Boolean detected = performVersionDetection(prefixKey);
            if (detected == null) {
                // 探测失败：本次降级为旧版本模式返回，但不写缓存，下次调用重试
                return false;
            }
            versionByPrefix.put(prefixKey, detected);
            logger.info("UCenter version detected: " +
                    (detected ? "1.7.0+" : "< 1.7.0"));
            return detected;
        }
    }

    /**
     * 执行实际的版本检测逻辑
     *
     * @param tablePrefix 表前缀
     * @return true=存在secmobicc列，false=确认无该列，null=探测失败（不应缓存）
     */
    private Boolean performVersionDetection(String tablePrefix) {
        Connection conn = null;
        try {
            conn = getConnection();
            if (conn == null) {
                logger.warn("Cannot detect UCenter version: connection is null, will retry next time");
                return null; // 探测失败，不缓存
            }

            String tableName = tablePrefix + "members";

            // 使用 DatabaseMetaData 检测 secmobicc 列是否存在
            DatabaseMetaData metaData = conn.getMetaData();
            try (ResultSet columns = metaData.getColumns(null, null, tableName, "secmobicc")) {
                if (columns.next()) {
                    // 找到 secmobicc 列，说明是 1.7.0+
                    return Boolean.TRUE;
                }
            }

            return Boolean.FALSE; // 没有找到 secmobicc 列，确认为旧版本

        } catch (SQLException e) {
            logger.warn("Error detecting UCenter version, will retry next time: " + e.getMessage(), e);
            return null; // 探测失败，不缓存
        } catch (Exception e) {
            logger.warn("Unexpected error during version detection, will retry next time", e);
            return null; // 探测失败，不缓存
        } finally {
            if (conn != null) {
                releaseConnection(conn);
            }
        }
    }

    /**
     * 手动重置版本检测缓存（用于测试或配置更改），清空所有前缀的缓存结果
     */
    public void resetVersionCache() {
        synchronized (versionCheckLock) {
            versionByPrefix.clear();
            logger.info("UCenter version cache reset");
        }
    }
}
