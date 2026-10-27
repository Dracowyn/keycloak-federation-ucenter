package cn.isekai.keycloak.federation.ucenter.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.storage.DatastoreProvider;
import org.keycloak.storage.datastore.DefaultDatastoreProvider;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("UserData 身份及本地迁移边界")
class UserDataTest {
    private static final String PROVIDER_ID = "ucenter-provider";
    private static final String UID = "42";
    private static final String USERNAME = "alice";

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    @DisplayName("构造器不调用会话或持久化存储，配置仍可读取")
    void constructorDoesNotAccessStorage(boolean emailVerified) {
        KeycloakSession session = proxy(KeycloakSession.class, (object, method, args) -> {
            throw new AssertionError("构造期间不应调用会话: " + method.getName());
        });
        ComponentModel component = component();
        component.getConfig().putSingle("email-verified", Boolean.toString(emailVerified));

        UserData user = assertDoesNotThrow(() -> new UserData(session, null, component));

        assertTrue(user.isEnabled());
        assertEquals(emailVerified, user.isEmailVerified());
        assertThrows(IllegalStateException.class, user::getId);
    }

    @Test
    @DisplayName("不同 uid 生成不同身份，变更 uid 会使缓存失效")
    void distinctIdsAndUidChanges() {
        UserData first = new UserData(null, null, component());
        UserData second = new UserData(null, null, component());
        first.setUserId("42");
        second.setUserId("43");

        assertEquals("f:" + PROVIDER_ID + ":42", first.getId());
        assertNotEquals(first.getId(), second.getId());
        first.setUserId("44");
        assertEquals("f:" + PROVIDER_ID + ":44", first.getId());
        first.setUserId("42");
        assertEquals("f:" + PROVIDER_ID + ":42", first.getId());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    @DisplayName("未设置或清空 uid 时拒绝产生联邦身份，随后可重新设置")
    void unsetUidNeverProducesAnId(String unsetUid) {
        UserData user = new UserData(null, null, component());
        user.setUserId(UID);
        assertEquals("f:" + PROVIDER_ID + ":42", user.getId());

        user.setUserId(unsetUid);
        assertThrows(IllegalStateException.class, user::getId);
        user.setUserId("99");
        assertEquals("f:" + PROVIDER_ID + ":99", user.getId());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    @DisplayName("缺少 uid 时不查询或创建本地账号")
    void unsetUidNeverCreatesLocalUser(String unsetUid) {
        Fixture fixture = new Fixture();
        fixture.user.setUserId(unsetUid);

        assertNull(fixture.user.getLocalUser(fixture.realm));
        assertEquals(0, fixture.lookupCalls);
        assertEquals(0, fixture.addCalls);
        assertEquals(0, fixture.created.writes);
    }

    @Test
    @DisplayName("只返回联邦链接及 uid 同时匹配的既有用户，不修改其资料")
    void returnsMatchingExistingUserWithoutWrites() {
        Fixture fixture = new Fixture();
        fixture.existing = new LocalUser(PROVIDER_ID, UID);

        assertSame(fixture.existing.model, fixture.user.getLocalUser(fixture.realm));
        assertEquals(0, fixture.addCalls);
        assertEquals(0, fixture.existing.writes);
    }

    @ParameterizedTest
    @CsvSource(value = {
            "other-provider,42",
            "NULL,42",
            "ucenter-provider,99",
            "ucenter-provider,NULL",
            "NULL,NULL"
    }, nullValues = "NULL")
    @DisplayName("拒绝未绑定、其他联邦或 uid 不匹配的同名用户，不修改资料")
    void rejectsForeignExistingUser(String federationLink, String uid) {
        Fixture fixture = new Fixture();
        fixture.existing = new LocalUser(federationLink, uid);

        assertNull(fixture.user.getLocalUser(fixture.realm));
        assertEquals(0, fixture.addCalls);
        assertEquals(0, fixture.existing.writes);
    }

    @ParameterizedTest
    @CsvSource(value = {
            "ucenter-provider,42,true",
            "other-provider,42,false",
            "NULL,42,false",
            "ucenter-provider,99,false",
            "ucenter-provider,NULL,false",
            "NULL,NULL,false"
    }, nullValues = "NULL")
    @DisplayName("并发添加冲突后的重载也执行相同归属校验")
    void duplicateReloadChecksIdentity(String federationLink, String uid, boolean matches) {
        Fixture fixture = new Fixture();
        fixture.duplicate = new ModelDuplicateException("concurrent username");
        fixture.existing = new LocalUser(federationLink, uid);

        UserModel result = fixture.user.getLocalUser(fixture.realm);

        if (matches) {
            assertSame(fixture.existing.model, result);
        } else {
            assertNull(result);
        }
        assertEquals(1, fixture.addCalls);
        assertEquals(2, fixture.lookupCalls);
        assertEquals(0, fixture.existing.writes);
    }

    @Test
    @DisplayName("并发添加冲突后仍找不到用户时保留原始异常")
    void duplicateWithoutVisibleUserRethrowsOriginalException() {
        Fixture fixture = new Fixture();
        fixture.duplicate = new ModelDuplicateException("concurrent username");

        assertSame(fixture.duplicate, assertThrows(ModelDuplicateException.class,
                () -> fixture.user.getLocalUser(fixture.realm)));
        assertEquals(1, fixture.addCalls);
        assertEquals(2, fixture.lookupCalls);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    @DisplayName("查询迁移的手机号始终未验证，不受配置影响")
    void migrationNeverVerifiesPhone(boolean configuredVerified) {
        ComponentModel component = component();
        component.getConfig().putSingle("phone-number-verified", Boolean.toString(configuredVerified));
        Fixture fixture = new Fixture(component);
        fixture.user.setPhoneNumber("+8613800138000");

        assertSame(fixture.created.model, fixture.user.getLocalUser(fixture.realm));
        assertEquals(1, fixture.addCalls);
        assertEquals(PROVIDER_ID, fixture.created.federationLink);
        assertEquals(UID, fixture.created.attributes.get("ucenter-uid"));
        assertEquals("+8613800138000", fixture.created.attributes.get("phoneNumber"));
        assertEquals("false", fixture.created.attributes.get("phoneNumberVerified"));
        assertEquals(USERNAME, fixture.created.properties.get("Username"));
        assertEquals("alice@example.com", fixture.created.properties.get("Email"));
        assertEquals(1234L, fixture.created.properties.get("CreatedTimestamp"));
        assertEquals(true, fixture.created.properties.get("Enabled"));
        assertEquals(true, fixture.created.properties.get("EmailVerified"));
        assertFalse(fixture.created.verifiedPhoneWritten);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @DisplayName("没有手机号的查询迁移也明确保持未验证")
    void migrationWithoutPhoneIsUnverified(String phone) {
        Fixture fixture = new Fixture();
        fixture.user.setPhoneNumber(phone);

        fixture.user.getLocalUser(fixture.realm);

        assertFalse(fixture.created.attributes.containsKey("phoneNumber"));
        assertEquals("false", fixture.created.attributes.get("phoneNumberVerified"));
        assertFalse(fixture.created.verifiedPhoneWritten);
    }

    @Test
    @DisplayName("添加后发生资料唯一性冲突时不误判为并发添加冲突")
    void profileConflictIsNotSwallowed() {
        Fixture fixture = new Fixture();
        fixture.created.emailConflict = new ModelDuplicateException("duplicate email");

        assertSame(fixture.created.emailConflict, assertThrows(ModelDuplicateException.class,
                () -> fixture.user.getLocalUser(fixture.realm)));
        assertEquals(1, fixture.lookupCalls);
        assertEquals(1, fixture.addCalls);
    }

    private static ComponentModel component() {
        ComponentModel component = new ComponentModel();
        component.setId(PROVIDER_ID);
        return component;
    }

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private static final class Fixture {
        final RealmModel realm = proxy(RealmModel.class, (object, method, args) -> {
            throw new AssertionError("不应调用 Realm: " + method.getName());
        });
        final LocalUser created = new LocalUser(null, null);
        final UserData user;
        LocalUser existing;
        ModelDuplicateException duplicate;
        int lookupCalls;
        int addCalls;

        Fixture() {
            this(component());
        }

        Fixture(ComponentModel component) {
            UserProvider localStorage = proxy(UserProvider.class, (object, method, args) -> {
                assertSame(realm, args[0]);
                assertEquals(USERNAME, args[1]);
                switch (method.getName()) {
                    case "getUserByUsername":
                        lookupCalls++;
                        if (duplicate != null && lookupCalls == 1) {
                            return null;
                        }
                        return existing == null ? null : existing.model;
                    case "addUser":
                        addCalls++;
                        if (duplicate != null) {
                            throw duplicate;
                        }
                        return created.model;
                    default:
                        throw new AssertionError("意外的本地存储调用: " + method.getName());
                }
            });
            DefaultDatastoreProvider datastore = new DefaultDatastoreProvider(null, null) {
                @Override
                public UserProvider userLocalStorage() {
                    return localStorage;
                }
            };
            KeycloakSession session = proxy(KeycloakSession.class, (object, method, args) -> {
                if (method.getName().equals("getProvider") && args.length == 1
                        && args[0] == DatastoreProvider.class) {
                    return datastore;
                }
                throw new AssertionError("意外的会话调用: " + method.getName());
            });
            user = new UserData(session, realm, component);
            user.setUserId(UID);
            user.setUsername(USERNAME);
            user.setEmail("alice@example.com");
            user.setCreatedTimestamp(1234L);
        }
    }

    private static final class LocalUser {
        final UserModel model;
        final Map<String, String> attributes = new HashMap<>();
        final Map<String, Object> properties = new HashMap<>();
        String federationLink;
        ModelDuplicateException emailConflict;
        int writes;
        boolean verifiedPhoneWritten;

        LocalUser(String federationLink, String uid) {
            this.federationLink = federationLink;
            attributes.put("ucenter-uid", uid);
            model = proxy(UserModel.class, (object, method, args) -> {
                switch (method.getName()) {
                    case "getFederationLink":
                        return this.federationLink;
                    case "getFirstAttribute":
                        return attributes.get((String) args[0]);
                    case "setFederationLink":
                        writes++;
                        this.federationLink = (String) args[0];
                        return null;
                    case "setSingleAttribute":
                        writes++;
                        attributes.put((String) args[0], (String) args[1]);
                        if ("phoneNumberVerified".equals(args[0]) && "true".equals(args[1])) {
                            verifiedPhoneWritten = true;
                        }
                        return null;
                    case "setEmail":
                        if (emailConflict != null) {
                            throw emailConflict;
                        }
                        break;
                    case "setUsername":
                    case "setCreatedTimestamp":
                    case "setFirstName":
                    case "setEnabled":
                    case "setEmailVerified":
                        break;
                    default:
                        throw new AssertionError("意外的用户调用: " + method.getName());
                }
                writes++;
                properties.put(method.getName().substring(3), args[0]);
                return null;
            });
        }
    }
}
