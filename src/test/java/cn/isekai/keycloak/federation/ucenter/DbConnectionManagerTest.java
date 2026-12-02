package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.Driver;
import java.sql.DriverPropertyInfo;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("DbConnectionManager 池缓存、关闭语义与版本探测缓存")
class DbConnectionManagerTest {
    private static final long WAIT_SECONDS = 5;
    private static final String PASSWORD = "test-password";

    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final List<Gate> gates = new ArrayList<>();
    private TestDriver driver;
    private UCenterConfig config;

    @BeforeEach
    void registerDriver() throws SQLException {
        driver = new TestDriver();
        RoutingTestDriver.register(driver.url, driver);
        config = config("pool-user", PASSWORD);
    }

    @AfterEach
    void cleanUp() throws Exception {
        for (Gate gate : gates) {
            gate.open();
        }
        executor.shutdownNow();
        try {
            assertTrue(executor.awaitTermination(WAIT_SECONDS, TimeUnit.SECONDS));
        } finally {
            try {
                DbConnectionManager.shutdownAll();
            } finally {
                RoutingTestDriver.unregister(driver.url);
            }
        }
    }

    @Test
    @DisplayName("同配置复用同一实例，改密或换用户后换新池")
    void cacheKeyIncludesUserAndPasswordDigest() {
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        assertSame(pool, DbConnectionManager.getInstance(config("pool-user", PASSWORD)));

        DbConnectionManager rotated = DbConnectionManager.getInstance(config("pool-user", "rotated-password"));
        assertNotSame(pool, rotated);
        assertSame(rotated, DbConnectionManager.getInstance(config("pool-user", "rotated-password")));
        assertNotSame(pool, DbConnectionManager.getInstance(config("other-user", PASSWORD)));
        assertSame(pool, DbConnectionManager.getInstance(config));
    }

    @Test
    @DisplayName("关闭空闲连接且永久拒绝借用，同配置只会创建新池")
    void shutdownIsTerminalAndReplacesClosedCachedPool() throws Exception {
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        Connection borrowed = pool.getConnection();
        assertNotNull(borrowed);
        pool.releaseConnection(borrowed);
        assertFalse(connection.closed.get());

        pool.shutdown();
        pool.shutdown();

        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertNull(pool.getConnection());
        assertEquals(1, driver.connectCalls.get());

        DbConnectionManager replacement = DbConnectionManager.getInstance(config);
        assertNotSame(pool, replacement);
        assertSame(replacement, DbConnectionManager.getInstance(config));
        StubConnection fresh = expectConnection();
        Connection freshBorrowed = replacement.getConnection();
        assertNotNull(freshBorrowed);
        replacement.releaseConnection(freshBorrowed);
        assertFalse(fresh.closed.get());
        assertNull(pool.getConnection());
    }

    @Test
    @DisplayName("关闭不干扰已借连接，最后一个连接归还时才关闭")
    void lateReturnClosesConnectionWithoutRecaching() throws Exception {
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        Connection borrowed = pool.getConnection();
        assertNotNull(borrowed);

        pool.shutdown();
        assertFalse(connection.closed.get());
        assertNull(pool.getConnection());
        assertTrue(borrowed.isValid(1));
        assertFalse(connection.closed.get());

        pool.releaseConnection(borrowed);
        pool.releaseConnection(null);
        pool.shutdown();

        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertNull(pool.getConnection());
        assertEquals(1, driver.connectCalls.get());
    }

    @Test
    @DisplayName("建连期间关闭不阻塞关闭操作，完成的新连接关闭而非交出")
    void connectionCreatedDuringShutdownIsClosed() throws Exception {
        StubConnection connection = expectConnection();
        Gate connecting = gate();
        driver.connectGate = connecting;
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        Future<Connection> borrow = executor.submit(pool::getConnection);
        connecting.awaitEntered();

        finish(executor.submit(pool::shutdown));
        assertNull(pool.getConnection());
        connecting.open();

        assertNull(finish(borrow));
        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
    }

    @Test
    @DisplayName("移除指定池先终止旧池，慢关闭期间可创建并保留新池")
    void shutdownInstanceDoesNotHoldRegistryLockDuringJdbcClose() throws Exception {
        StubConnection oldConnection = expectConnection();
        DbConnectionManager oldPool = DbConnectionManager.getInstance(config);
        oldPool.releaseConnection(oldPool.getConnection());
        Gate closing = gate();
        oldConnection.closeGate = closing;

        Future<?> shutdown = executor.submit(() -> DbConnectionManager.shutdownInstance(config));
        closing.awaitEntered();
        assertNull(oldPool.getConnection());
        DbConnectionManager replacement = finish(executor.submit(() -> DbConnectionManager.getInstance(config)));
        assertNotSame(oldPool, replacement);
        StubConnection fresh = expectConnection();
        Connection freshBorrowed = replacement.getConnection();
        assertNotNull(freshBorrowed);
        replacement.releaseConnection(freshBorrowed);
        closing.open();
        finish(shutdown);

        assertTrue(oldConnection.closed.get());
        assertFalse(fresh.closed.get());
        assertSame(replacement, DbConnectionManager.getInstance(config));
    }

    @Test
    @DisplayName("全部关闭先终止并移除旧池，慢关闭不会误删期间创建的新池")
    void shutdownAllDoesNotOrphanConcurrentReplacement() throws Exception {
        StubConnection idle = expectConnection();
        DbConnectionManager oldPool = DbConnectionManager.getInstance(config);
        oldPool.releaseConnection(oldPool.getConnection());
        UCenterConfig otherConfig = config("other-user", PASSWORD);
        DbConnectionManager otherOldPool = DbConnectionManager.getInstance(otherConfig);
        StubConnection checkedOut = expectConnection();
        Connection otherBorrowed = otherOldPool.getConnection();
        assertNotNull(otherBorrowed);
        Gate closing = gate();
        idle.closeGate = closing;

        Future<?> shutdown = executor.submit(DbConnectionManager::shutdownAll);
        closing.awaitEntered();
        assertNull(oldPool.getConnection());
        assertNull(otherOldPool.getConnection());
        DbConnectionManager replacement = finish(executor.submit(() -> DbConnectionManager.getInstance(config)));
        DbConnectionManager otherReplacement = finish(executor.submit(() -> DbConnectionManager.getInstance(otherConfig)));
        assertNotSame(oldPool, replacement);
        assertNotSame(otherOldPool, otherReplacement);
        StubConnection fresh = expectConnection();
        Connection freshBorrowed = replacement.getConnection();
        assertNotNull(freshBorrowed);
        replacement.releaseConnection(freshBorrowed);
        closing.open();
        finish(shutdown);
        assertFalse(checkedOut.closed.get());
        otherOldPool.releaseConnection(otherBorrowed);

        assertTrue(idle.closed.get());
        assertTrue(checkedOut.closed.get());
        assertFalse(fresh.closed.get());
        assertSame(replacement, DbConnectionManager.getInstance(config));
        assertSame(otherReplacement, DbConnectionManager.getInstance(otherConfig));
    }

    @Test
    @DisplayName("版本探测失败不缓存，成功结果按表前缀缓存直至重置")
    void versionDetectionCachesOnlySuccessfulProbesPerPrefix() {
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        driver.failConnect = true;
        assertFalse(pool.detectUCenter170("uc_"));
        driver.failConnect = false;
        // 失败后有退避窗口（见 versionProbeFailureBacksOffWithoutBorrowing），这里让它立即过期，验证失败没有被缓存
        pool.expireVersionProbeBackoffForTesting();

        StubConnection connection = expectConnection();
        connection.tablesWithPhone = Set.of("uc_members");
        assertTrue(pool.detectUCenter170("uc_"));
        assertFalse(pool.detectUCenter170("old_"));

        connection.tablesWithPhone = Set.of("old_members");
        assertTrue(pool.detectUCenter170("uc_"));
        assertFalse(pool.detectUCenter170("old_"));

        pool.resetVersionCache();
        assertFalse(pool.detectUCenter170("uc_"));
        assertTrue(pool.detectUCenter170("old_"));
        assertEquals(2, driver.connectCalls.get());
    }

    @Test
    @DisplayName("版本探测失败后的退避窗口内再探测不借连接，已在锁上排队的线程拿到锁后同样直接返回")
    void versionProbeFailureBacksOffWithoutBorrowing() throws Exception {
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        driver.failConnect = true;
        Gate connecting = gate();
        driver.connectGate = connecting;
        // 第一个线程持锁探测，卡在建连上；第二个线程在锁上排队
        Future<Boolean> holder = executor.submit(() -> pool.detectUCenter170("uc_"));
        connecting.awaitEntered();
        AtomicReference<Thread> queuedThread = new AtomicReference<>();
        Future<Boolean> queued = executor.submit(() -> {
            queuedThread.set(Thread.currentThread());
            return pool.detectUCenter170("uc_");
        });
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
        while (queuedThread.get() == null || queuedThread.get().getState() != Thread.State.BLOCKED) {
            assertTrue(System.nanoTime() < deadline, "第二个线程未在版本探测锁上排队");
            Thread.onSpinWait();
        }
        connecting.open();
        assertFalse(finish(holder));
        assertFalse(finish(queued));
        assertEquals(1, driver.connectCalls.get());

        // 窗口内：UCenter 已恢复，探测仍直接按失败返回，不借连接
        driver.connectGate = null;
        driver.failConnect = false;
        StubConnection connection = expectConnection();
        connection.tablesWithPhone = Set.of("uc_members");
        assertFalse(pool.detectUCenter170("uc_"));
        assertEquals(DbConnectionManager.UCenterVersion.UNKNOWN, pool.probeUCenterVersion("uc_"));
        assertEquals(1, driver.connectCalls.get());

        // 窗口过后照常探测，确定的结果按表前缀缓存
        pool.expireVersionProbeBackoffForTesting();
        assertEquals(DbConnectionManager.UCenterVersion.UCENTER_170, pool.probeUCenterVersion("uc_"));
        assertEquals(DbConnectionManager.UCenterVersion.UCENTER_170, pool.cachedUCenterVersion("uc_"));
        assertEquals(2, driver.connectCalls.get());
    }

    @Test
    @DisplayName("URL 或表前缀不合规：返回不缓存的停用实例，取不到连接、不探测版本，也不建池")
    void invalidConfigurationYieldsDisabledInstanceWithoutPool() {
        int poolsBefore = RoutingTestDriver.instances();
        List<UCenterConfig> invalid = List.of(
                configWith(driver.url + "?allowLoadLocalInfile=true", "uc_"),
                configWith(driver.url, "uc_`"));
        for (UCenterConfig bad : invalid) {
            DbConnectionManager disabled = DbConnectionManager.getInstance(bad);
            assertNotSame(disabled, DbConnectionManager.getInstance(bad));
            assertNull(disabled.getConnection());
            assertFalse(disabled.detectUCenter170("uc_"));
        }
        assertEquals(0, driver.connectCalls.get());
        assertEquals(poolsBefore, RoutingTestDriver.instances());

        // 对照：同一 URL 配合规前缀照常建池，说明上面没建池不是因为驱动不可用
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(configWith(driver.url, "uc_"));
        Connection borrowed = pool.getConnection();
        assertNotNull(borrowed);
        pool.releaseConnection(borrowed);
        assertEquals(poolsBefore + 1, RoutingTestDriver.instances());
        assertFalse(connection.closed.get());
    }

    @Test
    @DisplayName("同一连接重复归还不改动在途计数：关池后另一个借出的连接仍可用，最后归还时才关闭")
    void doubleReleaseDoesNotCorruptInFlightCount() throws Exception {
        StubConnection first = expectConnection();
        StubConnection second = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        Connection released = pool.getConnection();
        Connection kept = pool.getConnection();
        assertNotNull(released);
        assertNotNull(kept);

        pool.releaseConnection(released);
        pool.releaseConnection(released);
        pool.shutdown();

        assertTrue(kept.isValid(1));
        assertFalse(first.closed.get());
        assertFalse(second.closed.get());

        pool.releaseConnection(kept);
        assertTrue(first.closed.get());
        assertTrue(second.closed.get());
        assertNull(pool.getConnection());
        assertEquals(2, driver.connectCalls.get());
    }

    private UCenterConfig config(String username, String password) {
        ComponentModel model = new ComponentModel();
        model.getConfig().putSingle("jdbc-url", driver.url);
        model.getConfig().putSingle("db-user", username);
        model.getConfig().putSingle("db-pass", password);
        return new UCenterConfig(model);
    }

    private static UCenterConfig configWith(String url, String tablePrefix) {
        ComponentModel model = new ComponentModel();
        model.getConfig().putSingle("jdbc-url", url);
        model.getConfig().putSingle("table-prefix", tablePrefix);
        model.getConfig().putSingle("db-user", "pool-user");
        model.getConfig().putSingle("db-pass", PASSWORD);
        return new UCenterConfig(model);
    }

    private StubConnection expectConnection() {
        StubConnection connection = new StubConnection();
        driver.connections.add(connection.connection);
        return connection;
    }

    private Gate gate() {
        Gate gate = new Gate();
        gates.add(gate);
        return gate;
    }

    private static <T> T finish(Future<T> future) throws Exception {
        return future.get(WAIT_SECONDS, TimeUnit.SECONDS);
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler);
    }

    private static final class Gate {
        private final CountDownLatch entered = new CountDownLatch(1);
        private final CountDownLatch proceed = new CountDownLatch(1);

        void awaitEntered() throws InterruptedException {
            assertTrue(entered.await(WAIT_SECONDS, TimeUnit.SECONDS), "工作线程未进入预期的 JDBC 操作");
        }

        void block() throws SQLException {
            entered.countDown();
            try {
                proceed.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new SQLException("测试 JDBC 操作被中断", e);
            }
        }

        void open() {
            proceed.countDown();
        }
    }

    /** 只实现 Agroal 建连、校验、归还与版本探测会调用的方法。 */
    private static final class StubConnection {
        static final String CATALOG = "ucenter";
        final AtomicBoolean closed = new AtomicBoolean();
        final AtomicInteger closeCalls = new AtomicInteger();
        volatile Gate closeGate;
        // 含 secmobicc 列的表名
        volatile Set<String> tablesWithPhone = Set.of();
        final Connection connection = proxy(Connection.class, (proxy, method, args) -> {
            switch (method.getName()) {
                case "getTransactionIsolation":
                    return Connection.TRANSACTION_REPEATABLE_READ;
                case "getHoldability":
                    return ResultSet.HOLD_CURSORS_OVER_COMMIT;
                case "setAutoCommit":
                case "clearWarnings":
                case "getWarnings":
                    return null;
                case "isClosed":
                    return closed.get();
                case "isValid":
                    return !closed.get();
                case "getMetaData":
                    return metaData();
                case "getCatalog":
                    return CATALOG;
                case "close":
                    closeCalls.incrementAndGet();
                    if (closeGate != null) {
                        closeGate.block();
                    }
                    closed.set(true);
                    return null;
                case "equals":
                    return proxy == args[0];
                case "hashCode":
                    return System.identityHashCode(proxy);
                case "toString":
                    return "StubConnection";
                default:
                    throw new UnsupportedOperationException(method.getName());
            }
        });

        private DatabaseMetaData metaData() {
            return proxy(DatabaseMetaData.class, (proxy, method, args) -> switch (method.getName()) {
                case "getSearchStringEscape" -> "\\";
                // 只认当前库；表名、列名按字面匹配（去掉转义符后比较）
                case "getColumns" -> columns(CATALOG.equals(args[0])
                        && tablesWithPhone.contains(((String) args[2]).replace("\\", ""))
                        && "secmobicc".equals(((String) args[3]).replace("\\", "")));
                default -> throw new UnsupportedOperationException(method.getName());
            });
        }

        private static ResultSet columns(boolean found) {
            AtomicBoolean remaining = new AtomicBoolean(found);
            return proxy(ResultSet.class, (proxy, method, args) -> switch (method.getName()) {
                case "next" -> remaining.getAndSet(false);
                case "close" -> null;
                default -> throw new UnsupportedOperationException(method.getName());
            });
        }
    }

    private static final class TestDriver implements Driver {
        final String url = RoutingTestDriver.newUrl("pool-test");
        final LinkedBlockingQueue<Connection> connections = new LinkedBlockingQueue<>();
        final AtomicInteger connectCalls = new AtomicInteger();
        volatile Gate connectGate;
        volatile boolean failConnect;

        @Override
        public Connection connect(String url, Properties info) throws SQLException {
            if (!acceptsURL(url)) {
                return null;
            }
            connectCalls.incrementAndGet();
            if (connectGate != null) {
                connectGate.block();
            }
            if (failConnect) {
                throw new SQLException("模拟建连失败");
            }
            Connection connection = connections.poll();
            if (connection == null) {
                throw new SQLException("测试未安排额外连接");
            }
            return connection;
        }

        @Override
        public boolean acceptsURL(String url) {
            return this.url.equals(url);
        }

        @Override
        public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) {
            return new DriverPropertyInfo[0];
        }

        @Override
        public int getMajorVersion() {
            return 1;
        }

        @Override
        public int getMinorVersion() {
            return 0;
        }

        @Override
        public boolean jdbcCompliant() {
            return false;
        }

        @Override
        public java.util.logging.Logger getParentLogger() {
            return java.util.logging.Logger.getGlobal();
        }
    }
}
