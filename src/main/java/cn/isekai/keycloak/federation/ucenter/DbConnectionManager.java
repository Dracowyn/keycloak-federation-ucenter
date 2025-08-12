package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;

import java.sql.Connection;
import java.sql.DriverManager;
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
    private final int maxPoolSize;

    private DbConnectionManager(String jdbcUrl, String username, String password, int maxPoolSize) {
        this.jdbcUrl = jdbcUrl;
        this.username = username;
        this.password = password;
        this.maxPoolSize = maxPoolSize;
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

        try {
            if (connection == null || connection.isClosed()) {
                connection = createNewConnection();
            }
        } catch (SQLException e) {
            logger.error("Error checking connection state", e);
            connection = createNewConnection();
        } catch (Exception e) {
            logger.error("Error creating new connection", e);
            return null;
        }

        return connection;
    }

    /**
     * 释放数据库连接到连接池
     *
     * @param connection 要释放的连接
     */
    public void releaseConnection(Connection connection) {
        if (connection != null) {
            try {
                if (!connection.isClosed()) {
                    if (availableConnections.size() < maxPoolSize) {
                        availableConnections.offer(connection);
                    } else {
                        connection.close();
                    }
                }
            } catch (SQLException e) {
                logger.error("Error releasing connection to pool", e);
                try {
                    connection.close();
                } catch (SQLException ex) {
                    logger.error("Error closing connection", ex);
                }
            }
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
}
