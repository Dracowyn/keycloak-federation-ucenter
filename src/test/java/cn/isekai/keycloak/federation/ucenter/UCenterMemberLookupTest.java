package cn.isekai.keycloak.federation.ucenter;

import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync.PhoneOwnership;
import cn.isekai.keycloak.federation.ucenter.model.UserData;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverPropertyInfo;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("按手机号 / 邮箱反查 UCenter 用户")
class UCenterMemberLookupTest {
    private static final String EXPECTED_SQL =
            "SELECT * FROM `uc_members` WHERE `secmobile`=? AND `secmobicc` IN (?, ?) ORDER BY `uid` LIMIT 2";
    private static final String UID_SQL = "SELECT * FROM `uc_members` WHERE `uid`=?";
    private static final String EMAIL = "shared@example.com";
    private static final String PASSWORD = "correct horse";

    private final MembersDriver driver = new MembersDriver();
    // 本地库里的用户，按 ID 登记；同步规则按 ID 从这里取真实用户
    private final Map<String, UserModel> localUsers = new HashMap<>();

    @BeforeEach
    void registerDriver() throws SQLException {
        RoutingTestDriver.register(driver.url, driver);
        // 熔断状态是 static 的，按组件 ID 跨用例共享
        UCenterFederationProvider.resetCircuitBreakers();
    }

    @AfterEach
    void cleanUp() throws SQLException {
        UCenterFederationProvider.resetCircuitBreakers();
        try {
            DbConnectionManager.shutdownAll();
        } finally {
            RoutingTestDriver.unregister(driver.url);
        }
    }

    @Test
    @DisplayName("只执行走索引的精确查询；同一号码命中多个 UCenter 用户时视为未找到")
    void ambiguousPhoneNumberIsTreatedAsNotFound() {
        UCenterFederationProvider provider = provider();

        driver.rows = List.of(member("101"), member("102"));
        assertNull(provider.getUserByPhoneNumber("1", "2025550123", null));

        driver.rows = List.of(member("101"));
        UserData unique = provider.getUserByPhoneNumber("1", "2025550123", null);
        assertEquals("101", unique.getUserId());
        assertEquals("+1 2025550123", unique.getPhoneNumber());

        assertEquals(List.of(EXPECTED_SQL, EXPECTED_SQL), driver.statements);
        assertEquals(Map.of(1, "2025550123", 2, "1", 3, "+1"), driver.parameters);
    }

    @Test
    @DisplayName("标记已验证前的归属确认用同一条精确查询：只有一个 uid 持有该号码时才返回它")
    void uniquePhoneOwnerUsesTheSameExactQuery() {
        UCenterFederationProvider provider = provider();

        driver.rows = List.of(member("101"));
        assertEquals(PhoneOwnership.of("101"), provider.uniquePhoneOwnerUid("+1 2025550123"));
        driver.rows = List.of(member("101"), member("102"));
        assertEquals(PhoneOwnership.of(null), provider.uniquePhoneOwnerUid("+1 2025550123"));
        driver.rows = List.of();
        assertEquals(PhoneOwnership.of(null), provider.uniquePhoneOwnerUid("+1 2025550123"));
        // 不规范的号码不查库
        assertEquals(PhoneOwnership.of(null), provider.uniquePhoneOwnerUid("+1 2025-550-123"));

        assertEquals(List.of(EXPECTED_SQL, EXPECTED_SQL, EXPECTED_SQL), driver.statements);
        assertEquals(Map.of(1, "2025550123", 2, "1", 3, "+1"), driver.parameters);
    }

    @Test
    @DisplayName("同一邮箱命中多个 UCenter 用户时视为未找到；按用户名查询不受影响")
    void ambiguousEmailIsTreatedAsNotFound() {
        UCenterFederationProvider provider = provider();

        driver.rows = List.of(member("101"), member("102"));
        assertNull(provider.getUser(UCenterFederationProvider.LookupColumn.EMAIL, EMAIL, null));

        driver.rows = List.of(member("101"));
        assertEquals("101", provider.getUser(UCenterFederationProvider.LookupColumn.EMAIL, EMAIL, null).getUserId());

        driver.rows = List.of(member("101"), member("102"));
        assertEquals("101", provider.getUser(UCenterFederationProvider.LookupColumn.USERNAME, "user101", null).getUserId());

        String emailSql = "SELECT * FROM `uc_members` WHERE `email`=? ORDER BY `uid` LIMIT 2";
        assertEquals(List.of(emailSql, emailSql, "SELECT * FROM `uc_members` WHERE `username`=?"),
                driver.statements);
        assertEquals(Map.of(1, "user101"), driver.parameters);
    }

    @Test
    @DisplayName("区号带前导 0 的行视为没有号码：不按号码返回，密码登录时也不认领、不标记")
    void areaCodeWithLeadingZeroCountsAsNoPhoneNumber() {
        UCenterFederationProvider provider = provider(Map.of("phone-number-verified", "true"));
        String hash = UCenterUtils.bcrypt(PASSWORD);

        // 两行只差区号前导 0：精确查询只命中 uid 101 那一行，它的号码照常读出
        driver.rows = List.of(member("101", "1", hash));
        assertEquals("+1 2025550123",
                provider.getUser(UCenterFederationProvider.LookupColumn.UID, 101, null).getPhoneNumber());
        driver.rows = List.of(member("102", "01", hash));
        UserData padded = provider.getUser(UCenterFederationProvider.LookupColumn.UID, 102, null);
        assertTrue(padded.getUpstreamPhone().read());
        assertNull(padded.getPhoneNumber());
        // 即使这一行被按号码查了出来，也不算持有该号码
        assertEquals(0, provider.searchForUserByUserAttributeStream(null, "phoneNumber", "+1 2025550123").count());
        // uid 102 用 UCenter 密码登录：不写号码、标记与验证状态，也就不会去做归属核对；只记下「已看过」
        Map<String, String> attributes = new HashMap<>(Map.of("ucenter-uid", "102"));
        assertTrue(provider.isValid(null, localUser(attributes), UserCredentialModel.password(PASSWORD)));
        assertEquals(Map.of("ucenter-uid", "102", PhoneNumberSync.PHONE_CHECKED_ATTR, "true"), attributes);
        assertEquals(List.of(UID_SQL, UID_SQL, EXPECTED_SQL, UID_SQL), driver.statements);
    }

    @Test
    @DisplayName("未开启手机号同步：密码登录不探测版本，也不写任何手机号属性")
    void passwordLoginWithoutPhoneSyncNeitherProbesVersionNorTouchesPhone() {
        UCenterFederationProvider provider = provider(Map.of(
                "ucenter-170", "false", "phone-number-enabled", "false", "phone-number-verified", "true"));
        driver.rows = List.of(member("101", "1", UCenterUtils.bcrypt(PASSWORD)));

        Map<String, String> attributes = new HashMap<>(Map.of("ucenter-uid", "101"));
        assertTrue(provider.isValid(null, localUser(attributes), UserCredentialModel.password(PASSWORD)));

        assertEquals(Map.of("ucenter-uid", "101"), attributes);
        // 版本探测会读连接的当前库（getCatalog），这里只应出现按 uid 的查询
        assertEquals(List.of(UID_SQL), driver.statements);
    }

    @Test
    @DisplayName("开启手机号同步时先确定版本再借连接，探测失败后同一会话、熔断窗口内的新会话都不再借连接重探")
    void versionIsResolvedBeforeBorrowingAndNotReprobedWhileFailing() {
        // 自动探测版本；测试连接没有当前库，探测失败
        UCenterFederationProvider provider = provider(Map.of("ucenter-170", "false"));
        driver.rows = List.of(member("101"));

        UserData row = provider.getUser(UCenterFederationProvider.LookupColumn.UID, 101, null);
        assertEquals("101", row.getUserId());
        // 版本未知：号码按未读处理
        assertFalse(row.getUpstreamPhone().read());
        // 探测在查询之前、用的连接归还后再借给查询：只建过一个连接，没有持有连接时再借第二个
        assertEquals(List.of("getCatalog", UID_SQL), driver.statements);
        assertEquals(1, driver.connects.get());

        provider.getUser(UCenterFederationProvider.LookupColumn.UID, 101, null);
        provider(Map.of("ucenter-170", "false")).getUser(UCenterFederationProvider.LookupColumn.UID, 101, null);
        assertEquals(List.of("getCatalog", UID_SQL, UID_SQL, UID_SQL), driver.statements);
        assertEquals(1, driver.connects.get());
    }

    private UCenterFederationProvider provider() {
        return provider(Map.of());
    }

    private UCenterFederationProvider provider(Map<String, String> overrides) {
        ComponentModel model = new ComponentModel();
        model.setId("provider");
        model.getConfig().putSingle("jdbc-url", driver.url);
        model.getConfig().putSingle("db-user", "test");
        model.getConfig().putSingle("table-prefix", "uc_");
        model.getConfig().putSingle("ucenter-170", "true");
        model.getConfig().putSingle("phone-number-enabled", "true");
        overrides.forEach(model.getConfig()::putSingle);
        UCenterFederationProvider provider = new UCenterFederationProvider(null, model);
        // 测试没有 KeycloakSession：本地库只有 localUser 登记的用户，按号码查不到其他账户，缓存驱逐什么都不做
        provider.phoneNumberSync = new PhoneNumberSync(provider.config, model.getId(), provider::uniquePhoneOwnerUid,
                (realm, phone) -> Stream.empty(), (realm, id) -> localUsers.get(id), (realm, user) -> {
                });
        return provider;
    }

    private static Map<String, String> member(String uid) {
        return member(uid, "1", "");
    }

    private static Map<String, String> member(String uid, String areaCode, String passwordHash) {
        return Map.of("uid", uid, "email", EMAIL, "username", "user" + uid,
                "password", passwordHash, "salt", "", "regdate", "0", "secmobicc", areaCode, "secmobile", "2025550123");
    }

    /** 本组件联邦的本地用户，登记进本地库：属性读写落在 attributes 上，本地还没有密码凭据，迁移密码一律成功。 */
    private UserModel localUser(Map<String, String> attributes) {
        SubjectCredentialManager credentials = proxy(SubjectCredentialManager.class, Map.of(
                "getStoredCredentialsByTypeStream", args -> Stream.empty(),
                "updateCredential", args -> true));
        UserModel user = proxy(UserModel.class, Map.<String, Function<Object[], Object>>of(
                "getId", args -> "local-user",
                "getFederationLink", args -> "provider",
                "credentialManager", args -> credentials,
                "getFirstAttribute", args -> attributes.get((String) args[0]),
                "getAttributeStream", args -> Stream.ofNullable(attributes.get((String) args[0])),
                "setSingleAttribute", args -> attributes.put((String) args[0], (String) args[1]),
                "removeAttribute", args -> attributes.remove((String) args[0])));
        localUsers.put("local-user", user);
        return user;
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Map<String, java.util.function.Function<Object[], Object>> calls) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p, method, args) -> {
            var call = calls.get(method.getName());
            if (call == null) {
                throw new UnsupportedOperationException(method.getName());
            }
            return call.apply(args);
        });
    }

    /** 只认本测试 URL 的 JDBC 驱动，记录 SQL 与参数，结果集返回预设的 members 行。 */
    private static final class MembersDriver implements Driver {
        final String url = RoutingTestDriver.newUrl("phone-test");
        final List<String> statements = new ArrayList<>();
        final Map<Integer, String> parameters = new HashMap<>();
        // 建立过的物理连接数
        final AtomicInteger connects = new AtomicInteger();
        volatile List<Map<String, String>> rows = List.of();

        @Override
        public Connection connect(String url, Properties info) {
            if (!acceptsURL(url)) {
                return null;
            }
            connects.incrementAndGet();
            return proxy(Connection.class, Map.of(
                    "prepareStatement", args -> {
                        statements.add((String) args[0]);
                        return statement();
                    },
                    "isClosed", args -> false,
                    "isValid", args -> true,
                    // 版本探测先读当前库；记下来，未开启手机号同步的用例据此断言没有探测
                    "getCatalog", args -> {
                        statements.add("getCatalog");
                        return null;
                    },
                    // Agroal 建连与归还时读取默认属性、设置自动提交、检查告警
                    "getTransactionIsolation", args -> Connection.TRANSACTION_REPEATABLE_READ,
                    "getHoldability", args -> ResultSet.HOLD_CURSORS_OVER_COMMIT,
                    "setAutoCommit", args -> null,
                    "getWarnings", args -> null,
                    "close", args -> null));
        }

        private PreparedStatement statement() {
            return proxy(PreparedStatement.class, Map.of(
                    "setString", args -> parameters.put((Integer) args[0], (String) args[1]),
                    "setInt", args -> parameters.put((Integer) args[0], String.valueOf(args[1])),
                    "executeQuery", args -> resultSet(rows.iterator()),
                    "close", args -> null));
        }

        @SuppressWarnings("unchecked")
        private static ResultSet resultSet(Iterator<Map<String, String>> remaining) {
            Map<String, String>[] current = new Map[1];
            return proxy(ResultSet.class, Map.of(
                    "next", args -> {
                        current[0] = remaining.hasNext() ? remaining.next() : null;
                        return current[0] != null;
                    },
                    "getString", args -> current[0].get((String) args[0]),
                    "getLong", args -> Long.parseLong(current[0].get((String) args[0])),
                    "close", args -> null));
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
