package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * 简单的数据库连接池实现
 * @author dracowyn
 */
public class DbConnectionManager {
    private static final Logger logger = Logger.getLogger(DbConnectionManager.class);
    private static final ConcurrentHashMap<String, DbConnectionManager> POOLS = new ConcurrentHashMap<>();

    private final LinkedBlockingQueue<Connection> availableConnections;
    private final String jdbcUrl;
    private final String username;
    private final String password;
    
    // UCenter版本检测缓存（null=未检测，true=1.7.0+，false=旧版本）
    private volatile Boolean isUCenter170 = null;
    private final Object versionCheckLock = new Object();

    private DbConnectionManager(String jdbcUrl, String username, String password, int maxPoolSize) {
        this.jdbcUrl = jdbcUrl;
        this.username = username;
        this.password = password;
        this.availableConnections = new LinkedBlockingQueue<>(maxPoolSize);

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
        String key = config.getJdbcUrl() + config.getDbUser();
        return POOLS.computeIfAbsent(key, k -> new DbConnectionManager(
                config.getJdbcUrl(), config.getDbUser(), config.getDbPass(), 10));
    }

    /**
     * 获取数据库连接
     *
     * @return 数据库连接，如果获取失败返回null
     */
    public Connection getConnection() {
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

        return connection;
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
     * 检测是否为 UCenter 1.7.0+ 版本（通过检测 secmobicc 字段是否存在）
     * 结果会被缓存，只在首次调用时执行数据库查询
     * 
     * @param tablePrefix 表前缀
     * @return true 如果是 1.7.0+，false 否则
     */
    public boolean detectUCenter170(String tablePrefix) {
        // 双重检查锁模式
        if (isUCenter170 == null) {
            synchronized (versionCheckLock) {
                if (isUCenter170 == null) {
                    isUCenter170 = performVersionDetection(tablePrefix);
                    logger.info("UCenter version detected: " + 
                        (isUCenter170 ? "1.7.0+" : "< 1.7.0"));
                }
            }
        }
        return isUCenter170;
    }
    
    /**
     * 执行实际的版本检测逻辑
     */
    private boolean performVersionDetection(String tablePrefix) {
        Connection conn = null;
        try {
            conn = getConnection();
            if (conn == null) {
                logger.warn("Cannot detect UCenter version: connection is null, using safe mode (< 1.7.0)");
                return false; // 安全降级
            }
            
            String tableName = tablePrefix + "members";
            
            // 使用 DatabaseMetaData 检测 secmobicc 列是否存在
            DatabaseMetaData metaData = conn.getMetaData();
            try (ResultSet columns = metaData.getColumns(null, null, tableName, "secmobicc")) {
                if (columns.next()) {
                    // 找到 secmobicc 列，说明是 1.7.0+
                    return true;
                }
            }
            
            return false; // 没有找到 secmobicc 列
            
        } catch (SQLException e) {
            logger.error("Error detecting UCenter version: " + e.getMessage(), e);
            logger.warn("Falling back to UCenter < 1.7.0 mode");
            return false; // 出错时降级到旧版本模式
        } catch (Exception e) {
            logger.error("Unexpected error during version detection", e);
            return false;
        } finally {
            if (conn != null) {
                releaseConnection(conn);
            }
        }
    }
    
    /**
     * 手动重置版本检测缓存（用于测试或配置更改）
     */
    public void resetVersionCache() {
        synchronized (versionCheckLock) {
            isUCenter170 = null;
            logger.info("UCenter version cache reset");
        }
    }
}
