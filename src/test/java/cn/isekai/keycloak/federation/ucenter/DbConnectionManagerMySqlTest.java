package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 基于真实 MySQL 的连接池行为；没有 Docker 时整类跳过，mvn test 照常通过。
 */
@Testcontainers(disabledWithoutDocker = true)
@DisplayName("DbConnectionManager 基于 MySQL 容器")
class DbConnectionManagerMySqlTest {
    private static final int MAX_POOL_SIZE = 10;

    @Container
    private static final MySQLContainer MYSQL = new MySQLContainer("mysql:8")
            .withCreateContainerCmdModifier(cmd -> cmd.withName("ucagroal-mysql-" + UUID.randomUUID().toString().substring(0, 8)));

    private final List<Connection> borrowed = new ArrayList<>();
    private DbConnectionManager pool;

    @AfterEach
    void cleanUp() {
        for (Connection connection : borrowed) {
            pool.releaseConnection(connection);
        }
        DbConnectionManager.shutdownAll();
    }

    @Test
    @DisplayName("连接自动提交；11 个并发借用时第 11 个约 10 秒后拿到 null，归还后可再借")
    void borrowReturnAndAcquisitionTimeout() throws Exception {
        pool = DbConnectionManager.getInstance(config());

        Connection writer = pool.getConnection();
        assertNotNull(writer);
        assertTrue(writer.getAutoCommit());
        try (Statement statement = writer.createStatement()) {
            statement.executeUpdate("CREATE TABLE pool_probe (id INT PRIMARY KEY)");
            statement.executeUpdate("INSERT INTO pool_probe VALUES (1)");
        }
        pool.releaseConnection(writer);
        // 另开一条独立连接读取：写入在归还前已自动提交
        try (Connection direct = DriverManager.getConnection(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
             Statement statement = direct.createStatement();
             ResultSet rs = statement.executeQuery("SELECT COUNT(*) FROM pool_probe")) {
            assertTrue(rs.next());
            assertEquals(1, rs.getInt(1));
        }

        ExecutorService executor = Executors.newFixedThreadPool(MAX_POOL_SIZE + 1);
        try {
            List<Future<TimedBorrow>> futures = new ArrayList<>();
            for (int i = 0; i <= MAX_POOL_SIZE; i++) {
                futures.add(executor.submit(this::timedBorrow));
            }
            List<TimedBorrow> missed = new ArrayList<>();
            for (Future<TimedBorrow> future : futures) {
                TimedBorrow result = future.get(30, TimeUnit.SECONDS);
                if (result.connection() == null) {
                    missed.add(result);
                } else {
                    borrowed.add(result.connection());
                }
            }
            assertEquals(MAX_POOL_SIZE, borrowed.size());
            assertEquals(1, missed.size());
            Duration waited = missed.get(0).elapsed();
            assertTrue(waited.compareTo(Duration.ofMillis(9_500)) >= 0 && waited.compareTo(Duration.ofSeconds(15)) < 0,
                    "第 11 个借用应在约 10 秒后超时，实际 " + waited.toMillis() + " ms");
        } finally {
            executor.shutdownNow();
        }

        pool.releaseConnection(borrowed.remove(0));
        Connection again = pool.getConnection();
        assertNotNull(again);
        borrowed.add(again);
    }

    @Test
    @DisplayName("按 secmobicc 列区分新旧表结构，结果按表前缀缓存直至重置")
    void detectsSchemaVersionPerPrefix() throws SQLException {
        try (Connection direct = DriverManager.getConnection(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
             Statement statement = direct.createStatement()) {
            statement.executeUpdate("CREATE TABLE new_members (uid INT PRIMARY KEY, secmobicc VARCHAR(8), secmobile VARCHAR(20))");
            statement.executeUpdate("CREATE TABLE old_members (uid INT PRIMARY KEY, salt CHAR(6))");
        }
        pool = DbConnectionManager.getInstance(config());

        assertTrue(pool.detectUCenter170("new_"));
        assertFalse(pool.detectUCenter170("old_"));

        try (Connection direct = DriverManager.getConnection(MYSQL.getJdbcUrl(), MYSQL.getUsername(), MYSQL.getPassword());
             Statement statement = direct.createStatement()) {
            statement.executeUpdate("ALTER TABLE old_members ADD COLUMN secmobicc VARCHAR(8)");
        }
        assertFalse(pool.detectUCenter170("old_"));
        pool.resetVersionCache();
        assertTrue(pool.detectUCenter170("old_"));
    }

    @Test
    @DisplayName("版本探测只看当前库并按字面匹配表名：别的库里的 1.7.0 同名表、通配符能匹配上的表都不算")
    void versionDetectionIgnoresOtherDatabasesAndWildcards() throws SQLException {
        try (Connection root = DriverManager.getConnection(MYSQL.getJdbcUrl(), "root", MYSQL.getPassword());
             Statement statement = root.createStatement()) {
            statement.executeUpdate("CREATE DATABASE other_ucenter");
            statement.executeUpdate("CREATE TABLE other_ucenter.uc_members (uid INT PRIMARY KEY, secmobicc VARCHAR(8))");
            // 让池用的账号能看到别的库，否则元数据本来就查不到，测试失去意义
            statement.executeUpdate("GRANT SELECT ON other_ucenter.* TO '" + MYSQL.getUsername() + "'@'%'");
            // 当前库：旧结构的 uc_members，外加一张表名能被 uc_members 里的 _ 通配到的 1.7.0 结构表
            statement.executeUpdate("CREATE TABLE " + MYSQL.getDatabaseName() + ".uc_members (uid INT PRIMARY KEY, salt CHAR(6))");
            statement.executeUpdate("CREATE TABLE " + MYSQL.getDatabaseName() + ".ucxmembers (uid INT PRIMARY KEY, secmobicc VARCHAR(8))");
        }
        pool = DbConnectionManager.getInstance(config());

        assertFalse(pool.detectUCenter170("uc_"));
    }

    @Test
    @DisplayName("连接被服务端断开后，出错的连接归还时被丢弃，下一次借用拿到新的可用连接")
    void fatalErrorEvictsBrokenConnection() throws Exception {
        pool = DbConnectionManager.getInstance(config());
        Connection first = pool.getConnection();
        assertNotNull(first);
        long killedId = connectionId(first);
        pool.releaseConnection(first);

        try (Connection root = DriverManager.getConnection(MYSQL.getJdbcUrl(), "root", MYSQL.getPassword());
             Statement statement = root.createStatement()) {
            statement.execute("KILL " + killedId);
            awaitGone(statement, killedId);
        }

        // 空闲不到 30 秒，Agroal 不校验就把同一条物理连接借出，查询时遇到通信错误
        Connection stale = pool.getConnection();
        assertNotNull(stale);
        assertThrows(SQLException.class, () -> connectionId(stale));
        pool.releaseConnection(stale);

        Connection fresh = pool.getConnection();
        assertNotNull(fresh);
        borrowed.add(fresh);
        assertNotEquals(killedId, connectionId(fresh));
    }

    private static long connectionId(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT CONNECTION_ID()")) {
            assertTrue(rs.next());
            return rs.getLong(1);
        }
    }

    private static void awaitGone(Statement statement, long connectionId) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            try (ResultSet rs = statement.executeQuery(
                    "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = " + connectionId)) {
                rs.next();
                if (rs.getInt(1) == 0) {
                    return;
                }
            }
            Thread.sleep(50);
        }
        throw new AssertionError("被 KILL 的连接 5 秒内仍未断开");
    }

    private TimedBorrow timedBorrow() {
        long start = System.nanoTime();
        Connection connection = pool.getConnection();
        return new TimedBorrow(connection, Duration.ofNanos(System.nanoTime() - start));
    }

    private static UCenterConfig config() {
        ComponentModel model = new ComponentModel();
        model.getConfig().putSingle("jdbc-url", MYSQL.getJdbcUrl());
        model.getConfig().putSingle("db-user", MYSQL.getUsername());
        model.getConfig().putSingle("db-pass", MYSQL.getPassword());
        return new UCenterConfig(model);
    }

    private record TimedBorrow(Connection connection, Duration elapsed) {
    }
}
