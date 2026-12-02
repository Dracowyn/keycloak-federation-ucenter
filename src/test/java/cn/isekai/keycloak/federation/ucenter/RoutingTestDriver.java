package cn.isekai.keycloak.federation.ucenter;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 测试用驱动类：DbConnectionManager 固定交给 Agroal 一个驱动类、URL 只认 jdbc:mysql://，
 * 测试经本类把各自的假 URL 转给测试里的驱动实例。
 * <p>
 * Agroal 用 public 无参构造器实例化驱动类，所以状态都放在静态路由表里；实例化次数可用来判断是否建过池。
 */
public final class RoutingTestDriver implements Driver {
    private static final Map<String, Driver> ROUTES = new ConcurrentHashMap<>();
    private static final AtomicInteger INSTANCES = new AtomicInteger();

    public RoutingTestDriver() {
        INSTANCES.incrementAndGet();
    }

    /**
     * 生成能通过 URL 校验、各测试互不冲突的假地址
     *
     * @param label 主机名前缀
     * @return jdbc:mysql:// 形式的 URL
     */
    static String newUrl(String label) {
        return "jdbc:mysql://" + label + "-" + UUID.randomUUID() + "/ucenter";
    }

    /**
     * 登记路由，并让之后新建的 DbConnectionManager 使用本驱动类
     *
     * @param url      假 URL
     * @param delegate 实际处理该 URL 的测试驱动
     */
    static void register(String url, Driver delegate) {
        ROUTES.put(url, delegate);
        DbConnectionManager.useDriverClassForTesting(RoutingTestDriver.class);
    }

    /**
     * 撤销路由；路由表清空后恢复使用 Connector/J
     *
     * @param url 假 URL
     */
    static void unregister(String url) {
        ROUTES.remove(url);
        if (ROUTES.isEmpty()) {
            DbConnectionManager.useDriverClassForTesting(null);
        }
    }

    /**
     * @return Agroal 至今实例化本驱动类的次数（每建一个池一次）
     */
    static int instances() {
        return INSTANCES.get();
    }

    @Override
    public Connection connect(String url, Properties info) throws SQLException {
        Driver delegate = ROUTES.get(url);
        return delegate == null ? null : delegate.connect(url, info);
    }

    @Override
    public boolean acceptsURL(String url) {
        return ROUTES.containsKey(url);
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
