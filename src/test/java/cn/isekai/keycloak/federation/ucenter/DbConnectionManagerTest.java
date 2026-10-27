package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;

import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("DbConnectionManager 终止关闭与许可配对")
class DbConnectionManagerTest {
    private static final int POOL_SIZE = 10;
    private static final long WAIT_SECONDS = 5;

    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final List<Gate> gates = new ArrayList<>();
    private TestDriver driver;
    private UCenterConfig config;

    @BeforeEach
    void registerDriver() throws SQLException {
        driver = new TestDriver();
        DriverManager.registerDriver(driver);
        config = config("pool-user");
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
                DriverManager.deregisterDriver(driver);
            }
        }
    }

    @Test
    @DisplayName("关闭空闲连接且永久拒绝借用，同配置只会创建新池")
    void shutdownIsTerminalAndReplacesClosedCachedPool() throws Exception {
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        assertSame(connection.connection, pool.getConnection());
        pool.releaseConnection(connection.connection);

        pool.shutdown();
        pool.shutdown();

        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertNull(pool.getConnection());
        assertEquals(1, driver.connectCalls.get());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());

        DbConnectionManager replacement = DbConnectionManager.getInstance(config);
        assertNotSame(pool, replacement);
        assertSame(replacement, DbConnectionManager.getInstance(config));
        StubConnection fresh = expectConnection();
        assertSame(fresh.connection, replacement.getConnection());
        replacement.releaseConnection(fresh.connection);
        assertFalse(fresh.closed.get());
        assertNull(pool.getConnection());
    }

    @Test
    @DisplayName("关闭不干扰已借连接，迟归还时关闭并恰好释放一个许可")
    void lateReturnClosesConnectionWithoutRecaching() throws Exception {
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        assertSame(connection.connection, pool.getConnection());
        assertEquals(POOL_SIZE - 1, permits(pool).availablePermits());

        pool.shutdown();
        assertFalse(connection.closed.get());
        assertNull(pool.getConnection());
        assertEquals(POOL_SIZE - 1, permits(pool).availablePermits());

        pool.releaseConnection(connection.connection);
        pool.releaseConnection(null);
        pool.shutdown();

        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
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
        assertEquals(POOL_SIZE - 1, permits(pool).availablePermits());

        finish(executor.submit(pool::shutdown));
        assertNull(pool.getConnection());
        connecting.open();

        assertNull(finish(borrow));
        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
    }

    @Test
    @DisplayName("空闲连接校验期间关闭不阻塞关闭操作，校验完成后不能交出")
    void connectionValidatedDuringShutdownIsClosed() throws Exception {
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        assertSame(connection.connection, pool.getConnection());
        pool.releaseConnection(connection.connection);
        Gate validating = gate();
        connection.validGate = validating;

        Future<Connection> borrow = executor.submit(pool::getConnection);
        validating.awaitEntered();
        finish(executor.submit(pool::shutdown));
        validating.open();

        assertNull(finish(borrow));
        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertEquals(1, driver.connectCalls.get());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
    }

    @Test
    @DisplayName("归还在状态检查中暂停时关闭，恢复后必须关闭而非入队")
    void shutdownBetweenReturnCheckAndEnqueueClosesConnection() throws Exception {
        StubConnection connection = expectConnection();
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        assertSame(connection.connection, pool.getConnection());
        Gate checking = gate();
        connection.closedGate = checking;

        Future<?> release = executor.submit(() -> pool.releaseConnection(connection.connection));
        checking.awaitEntered();
        finish(executor.submit(pool::shutdown));
        checking.open();
        finish(release);

        assertTrue(connection.closed.get());
        assertEquals(1, connection.closeCalls.get());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
        assertNull(pool.getConnection());
    }

    @Test
    @DisplayName("已排队的借用在关闭后取得许可也不能建连或交出连接")
    void waitingBorrowerReleasesPermitAfterShutdown() throws Exception {
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        List<StubConnection> borrowed = new ArrayList<>();
        for (int i = 0; i < POOL_SIZE; i++) {
            StubConnection connection = expectConnection();
            borrowed.add(connection);
            assertSame(connection.connection, pool.getConnection());
        }
        Semaphore semaphore = permits(pool);
        assertEquals(0, semaphore.availablePermits());
        Future<Connection> waiting = executor.submit(pool::getConnection);
        awaitQueuedBorrower(semaphore);

        pool.shutdown();
        assertNull(finish(executor.submit(pool::getConnection)));
        pool.releaseConnection(borrowed.get(0).connection);
        assertNull(finish(waiting));
        for (int i = 1; i < borrowed.size(); i++) {
            pool.releaseConnection(borrowed.get(i).connection);
        }

        assertEquals(POOL_SIZE, semaphore.availablePermits());
        assertEquals(POOL_SIZE, driver.connectCalls.get());
        for (StubConnection connection : borrowed) {
            assertTrue(connection.closed.get());
            assertEquals(1, connection.closeCalls.get());
        }
    }

    @Test
    @DisplayName("建连与归还异常路径都保持许可配对")
    void failuresDoNotLeakPermits() throws Exception {
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        driver.failConnect = true;
        assertNull(pool.getConnection());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
        driver.failConnect = false;

        StubConnection stale = expectConnection();
        assertSame(stale.connection, pool.getConnection());
        pool.releaseConnection(stale.connection);
        stale.failClosedCheck = true;
        StubConnection fresh = expectConnection();
        assertSame(fresh.connection, pool.getConnection());
        assertTrue(stale.closed.get());
        assertEquals(POOL_SIZE - 1, permits(pool).availablePermits());

        fresh.failClosedCheck = true;
        pool.releaseConnection(fresh.connection);
        assertTrue(fresh.closed.get());
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
    }

    @Test
    @DisplayName("中断借用保留中断状态且不消耗许可")
    void interruptedBorrowPreservesInterruptAndPermits() throws Exception {
        DbConnectionManager pool = DbConnectionManager.getInstance(config);
        Future<Boolean> interrupted = executor.submit(() -> {
            Thread.currentThread().interrupt();
            try {
                return pool.getConnection() == null && Thread.currentThread().isInterrupted();
            } finally {
                Thread.interrupted();
            }
        });

        assertTrue(finish(interrupted));
        assertEquals(POOL_SIZE, permits(pool).availablePermits());
        assertEquals(0, driver.connectCalls.get());
    }

    @Test
    @DisplayName("移除指定池先终止旧池，慢关闭期间可创建并保留新池")
    void shutdownInstanceDoesNotHoldRegistryLockDuringJdbcClose() throws Exception {
        StubConnection oldConnection = expectConnection();
        DbConnectionManager oldPool = DbConnectionManager.getInstance(config);
        assertSame(oldConnection.connection, oldPool.getConnection());
        oldPool.releaseConnection(oldConnection.connection);
        Gate closing = gate();
        oldConnection.closeGate = closing;

        Future<?> shutdown = executor.submit(() -> DbConnectionManager.shutdownInstance(config));
        closing.awaitEntered();
        assertNull(oldPool.getConnection());
        DbConnectionManager replacement = finish(executor.submit(() -> DbConnectionManager.getInstance(config)));
        assertNotSame(oldPool, replacement);
        StubConnection fresh = expectConnection();
        assertSame(fresh.connection, replacement.getConnection());
        replacement.releaseConnection(fresh.connection);
        closing.open();
        finish(shutdown);

        assertTrue(oldConnection.closed.get());
        assertFalse(fresh.closed.get());
        assertSame(replacement, DbConnectionManager.getInstance(config));
        assertEquals(POOL_SIZE, permits(oldPool).availablePermits());
        assertEquals(POOL_SIZE, permits(replacement).availablePermits());
    }

    @Test
    @DisplayName("全部关闭先终止并移除旧池，慢关闭不会误删期间创建的新池")
    void shutdownAllDoesNotOrphanConcurrentReplacement() throws Exception {
        StubConnection idle = expectConnection();
        DbConnectionManager oldPool = DbConnectionManager.getInstance(config);
        assertSame(idle.connection, oldPool.getConnection());
        oldPool.releaseConnection(idle.connection);
        UCenterConfig otherConfig = config("other-user");
        DbConnectionManager otherOldPool = DbConnectionManager.getInstance(otherConfig);
        StubConnection checkedOut = expectConnection();
        assertSame(checkedOut.connection, otherOldPool.getConnection());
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
        assertSame(fresh.connection, replacement.getConnection());
        replacement.releaseConnection(fresh.connection);
        closing.open();
        finish(shutdown);
        otherOldPool.releaseConnection(checkedOut.connection);

        assertTrue(idle.closed.get());
        assertTrue(checkedOut.closed.get());
        assertFalse(fresh.closed.get());
        assertSame(replacement, DbConnectionManager.getInstance(config));
        assertSame(otherReplacement, DbConnectionManager.getInstance(otherConfig));
        assertEquals(POOL_SIZE, permits(oldPool).availablePermits());
        assertEquals(POOL_SIZE, permits(otherOldPool).availablePermits());
    }

    private UCenterConfig config(String username) {
        UCenterConfig result = new UCenterConfig(new ComponentModel());
        result.jdbcUrl = driver.url;
        result.dbUser = username;
        result.dbPass = "test-password";
        return result;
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

    private static Semaphore permits(DbConnectionManager pool) throws ReflectiveOperationException {
        Field field = DbConnectionManager.class.getDeclaredField("permits");
        field.setAccessible(true);
        return (Semaphore) field.get(pool);
    }

    private static void awaitQueuedBorrower(Semaphore semaphore) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
        while (!semaphore.hasQueuedThreads() && System.nanoTime() < deadline) {
            Thread.yield();
        }
        assertTrue(semaphore.hasQueuedThreads(), "借用线程必须已经阻塞于许可，不能靠调度时序碰运气");
    }

    private static <T> T finish(Future<T> future) throws Exception {
        return future.get(WAIT_SECONDS, TimeUnit.SECONDS);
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

    private static final class StubConnection {
        final AtomicBoolean closed = new AtomicBoolean();
        final AtomicInteger closeCalls = new AtomicInteger();
        volatile Gate closedGate;
        volatile Gate validGate;
        volatile Gate closeGate;
        volatile boolean failClosedCheck;
        final Connection connection = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(), new Class<?>[]{Connection.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "isClosed":
                            if (closedGate != null) {
                                closedGate.block();
                            }
                            if (failClosedCheck) {
                                throw new SQLException("模拟连接状态检查失败");
                            }
                            return closed.get();
                        case "isValid":
                            if (validGate != null) {
                                validGate.block();
                            }
                            return !closed.get();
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
    }

    private static final class TestDriver implements Driver {
        final String url = "jdbc:ucenter-pool-test:" + UUID.randomUUID();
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
