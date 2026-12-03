package cn.isekai.keycloak.federation.ucenter.model;

import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync;
import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync.PhoneOwnership;
import cn.isekai.keycloak.federation.ucenter.UCenterConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.cache.UserCache;
import org.keycloak.storage.DatastoreProvider;
import org.keycloak.storage.datastore.DefaultDatastoreProvider;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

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
    private static final String PHONE = "+1 2025550123";

    /** 只用于身份相关用例的 UserData：号码归属查询一律按查询失败处理。 */
    private static UserData identityOnly(KeycloakSession session, ComponentModel component) {
        return new UserData(session, null, component,
                new PhoneNumberSync(session, new UCenterConfig(component), component.getId(), phone -> PhoneOwnership.UNKNOWN));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    @DisplayName("构造器不调用会话或持久化存储，配置仍可读取")
    void constructorDoesNotAccessStorage(boolean emailVerified) {
        KeycloakSession session = proxy(KeycloakSession.class, (object, method, args) -> {
            throw new AssertionError("构造期间不应调用会话: " + method.getName());
        });
        ComponentModel component = component();
        component.getConfig().putSingle("email-verified", Boolean.toString(emailVerified));

        UserData user = assertDoesNotThrow(() -> identityOnly(session, component));

        assertTrue(user.isEnabled());
        assertEquals(emailVerified, user.isEmailVerified());
        assertThrows(IllegalStateException.class, user::getId);
    }

    @Test
    @DisplayName("不同 uid 生成不同身份，变更 uid 会使缓存失效")
    void distinctIdsAndUidChanges() {
        UserData first = identityOnly(null, component());
        UserData second = identityOnly(null, component());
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
        UserData user = identityOnly(null, component());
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
    @DisplayName("未信任 UCenter 手机号时（默认未配置），查询迁移的号码始终未验证，不受「标记手机号已验证」影响")
    void untrustedMigrationNeverVerifiesPhone(boolean configuredVerified) {
        ComponentModel component = component();
        component.getConfig().putSingle("phone-number-enabled", "true");
        // 不配置 phone-number-trusted：覆盖升级后缺键即未开启的默认路径
        component.getConfig().putSingle("phone-number-verified", Boolean.toString(configuredVerified));
        Fixture fixture = new Fixture(component);
        fixture.user.setPhoneNumber(PHONE);

        assertSame(fixture.created.model, fixture.user.getLocalUser(fixture.realm));
        assertEquals(1, fixture.addCalls);
        assertEquals(PROVIDER_ID, fixture.created.federationLink);
        assertEquals(UID, fixture.created.attributes.get("ucenter-uid"));
        assertEquals(PHONE, fixture.created.attributes.get("phoneNumber"));
        assertEquals(PHONE, fixture.created.attributes.get("ucenter-phone"));
        assertNull(fixture.created.attributes.get("phoneNumberVerified"));
        // 这一版本建的号：之后出现的已验证号码不按升级前的数据复核
        assertEquals("true", fixture.created.attributes.get(PhoneNumberSync.PHONE_CHECKED_ATTR));
        assertEquals(0, fixture.phoneSearches);
        assertEquals(USERNAME, fixture.created.properties.get("Username"));
        assertEquals("alice@example.com", fixture.created.properties.get("Email"));
        assertEquals(1234L, fixture.created.properties.get("CreatedTimestamp"));
        assertEquals(true, fixture.created.properties.get("Enabled"));
        assertEquals(true, fixture.created.properties.get("EmailVerified"));
        assertFalse(fixture.created.verifiedPhoneWritten);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @DisplayName("没有手机号的查询迁移不写号码，也不写 phoneNumberVerified（缺失即未验证）")
    void migrationWithoutPhoneIsUnverified(String phone) {
        Fixture fixture = new Fixture();
        fixture.user.setPhoneNumber(phone);

        fixture.user.getLocalUser(fixture.realm);

        assertFalse(fixture.created.attributes.containsKey("phoneNumber"));
        assertFalse(fixture.created.attributes.containsKey("ucenter-phone"));
        assertFalse(fixture.created.attributes.containsKey("phoneNumberVerified"));
        assertFalse(fixture.created.verifiedPhoneWritten);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @DisplayName("信任 UCenter 手机号时新建用户的号码标记为已验证，同号已被其他本地账户验证时不标记且不动对方")
    void trustedMigrationVerifiesPhoneUnlessVerifiedElsewhere(boolean verifiedElsewhere) {
        ComponentModel component = component();
        component.getConfig().putSingle("phone-number-enabled", "true");
        component.getConfig().putSingle("phone-number-trusted", "true");
        Fixture fixture = new Fixture(component);
        fixture.user.setPhoneNumber(PHONE);
        LocalUser owner = new LocalUser(null, null);
        owner.id = "other-user";
        owner.attributes.put("phoneNumber", PHONE);
        owner.attributes.put("phoneNumberVerified", Boolean.toString(verifiedElsewhere));
        fixture.phoneOwners.add(owner);

        assertSame(fixture.created.model, fixture.user.getLocalUser(fixture.realm));

        assertEquals(PHONE, fixture.created.attributes.get("phoneNumber"));
        assertEquals(PHONE, fixture.created.attributes.get("ucenter-phone"));
        assertEquals(verifiedElsewhere ? null : "true", fixture.created.attributes.get("phoneNumberVerified"));
        assertEquals(!verifiedElsewhere, fixture.created.verifiedPhoneWritten);
        assertEquals(1, fixture.phoneSearches);
        assertEquals(1, fixture.cacheEvictions);
        assertEquals(0, owner.writes);
        assertEquals(Boolean.toString(verifiedElsewhere), owner.attributes.get("phoneNumberVerified"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "43"})
    @DisplayName("按用户名即时迁移时，号码在 UCenter 不只属于本人（多人共用、查询失败或属于他人）就不标记已验证")
    void trustedMigrationDoesNotVerifyPhoneNotHeldByThisUidAlone(String ucenterOwner) {
        ComponentModel component = component();
        component.getConfig().putSingle("phone-number-enabled", "true");
        component.getConfig().putSingle("phone-number-trusted", "true");
        Fixture fixture = new Fixture(component);
        fixture.ucenterOwner = ucenterOwner.isEmpty() ? PhoneOwnership.UNKNOWN : PhoneOwnership.of(ucenterOwner);
        fixture.user.setPhoneNumber(PHONE);

        assertSame(fixture.created.model, fixture.user.getLocalUser(fixture.realm));

        assertEquals(PHONE, fixture.created.attributes.get("phoneNumber"));
        assertEquals(PHONE, fixture.created.attributes.get("ucenter-phone"));
        assertNull(fixture.created.attributes.get("phoneNumberVerified"));
        assertFalse(fixture.created.verifiedPhoneWritten);
        assertEquals(1, fixture.ownerLookups);
    }

    @Test
    @DisplayName("realm 不允许重复邮箱且邮箱已被其他本地账户占用时不迁移、不抛异常；允许重复邮箱时照常创建")
    void emailUsedByAnotherLocalUserIsNotMigrated() {
        Fixture fixture = new Fixture();
        fixture.emailOwner = new LocalUser(null, null);

        assertNull(fixture.user.getLocalUser(fixture.realm));
        assertEquals(1, fixture.emailLookups);
        assertEquals(0, fixture.addCalls);
        assertEquals(0, fixture.emailOwner.writes);

        Fixture allowed = new Fixture();
        allowed.emailOwner = new LocalUser(null, null);
        allowed.duplicateEmailsAllowed = true;

        assertSame(allowed.created.model, allowed.user.getLocalUser(allowed.realm));
        assertEquals(0, allowed.emailLookups);
        assertEquals(1, allowed.addCalls);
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

    @Test
    @DisplayName("Discuz 改名后按新名找不到时按 uid 找回本组件的旧账号：不判断邮箱占用、不新建、不改资料")
    void renamedUserIsRecoveredByUid() {
        Fixture fixture = new Fixture();
        LocalUser previous = account(PROVIDER_ID, UID, "previous-account");
        fixture.uidHolders.add(previous);
        // 邮箱正被旧账号占着：找回在邮箱判断之前，不会走到那里
        fixture.emailOwner = previous;

        assertSame(previous.model, fixture.user.getLocalUser(fixture.realm));
        assertFalse(fixture.user.isLocalUserCreated());
        assertEquals(1, fixture.uidSearches);
        assertTrue(fixture.uidSearchClosed);
        assertEquals(0, fixture.emailLookups);
        assertEquals(0, fixture.addCalls);
        assertEquals(0, previous.writes);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = "other-provider")
    @DisplayName("同 uid 的账号不归本组件时不找回，照旧判断邮箱占用并即时迁移")
    void uidHolderOfAnotherComponentIsNotRecovered(String federationLink) {
        Fixture fixture = new Fixture();
        LocalUser foreign = account(federationLink, UID, "foreign-account");
        fixture.uidHolders.add(foreign);

        assertSame(fixture.created.model, fixture.user.getLocalUser(fixture.realm));
        assertTrue(fixture.user.isLocalUserCreated());
        assertEquals(1, fixture.emailLookups);
        assertEquals(1, fixture.addCalls);
        assertEquals(0, foreign.writes);
    }

    @Test
    @DisplayName("先过滤归属再取前两个：排在两个其他组件账号后面的本组件账号照样找回")
    void linkedAccountAfterForeignHoldersIsRecovered() {
        Fixture fixture = new Fixture();
        LocalUser firstForeign = account("other-provider", UID, "first-foreign-account");
        LocalUser secondForeign = account("other-provider", UID, "second-foreign-account");
        LocalUser previous = account(PROVIDER_ID, UID, "previous-account");
        fixture.uidHolders.add(firstForeign);
        fixture.uidHolders.add(secondForeign);
        fixture.uidHolders.add(previous);

        assertSame(previous.model, fixture.user.getLocalUser(fixture.realm));
        assertFalse(fixture.user.isLocalUserCreated());
        assertEquals(0, fixture.emailLookups);
        assertEquals(0, fixture.addCalls);
        assertEquals(0, firstForeign.writes + secondForeign.writes + previous.writes);
    }

    @Test
    @DisplayName("本组件有两个账号持有同一 uid 时无法确定归属：返回 null，不判断邮箱、不即时迁移")
    void uidHeldByTwoLinkedAccountsReturnsNothing() {
        Fixture fixture = new Fixture();
        LocalUser first = account(PROVIDER_ID, UID, "first-account");
        LocalUser second = account(PROVIDER_ID, UID, "second-account");
        fixture.uidHolders.add(first);
        fixture.uidHolders.add(second);

        assertNull(fixture.user.getLocalUser(fixture.realm));
        assertFalse(fixture.user.isLocalUserCreated());
        assertEquals(0, fixture.emailLookups);
        assertEquals(0, fixture.addCalls);
        assertEquals(0, first.writes + second.writes);
    }

    @Test
    @DisplayName("经邮箱、号码或 id 查找进来（按用户名登录时 Keycloak 先命中本地同名账号，到不了这里），新名被不归本组件、本 uid 的本地账号占着：按 uid 找回本人的旧账号")
    void nameTakenByForeignUserFallsBackToUid() {
        Fixture fixture = new Fixture();
        fixture.existing = new LocalUser(null, null);
        LocalUser previous = account(PROVIDER_ID, UID, "previous-account");
        fixture.uidHolders.add(previous);

        assertSame(previous.model, fixture.user.getLocalUser(fixture.realm));
        assertFalse(fixture.user.isLocalUserCreated());
        assertEquals(1, fixture.uidSearches);
        assertEquals(0, fixture.addCalls);
        assertEquals(0, fixture.existing.writes);
        assertEquals(0, previous.writes);
    }

    @Test
    @DisplayName("ucenter-uid 只在数据库排序规则下等于 uid（尾随空格）时不算本人的账号")
    void collationEqualUidIsNotRecovered() {
        LocalUser padded = account(PROVIDER_ID, UID + " ", "padded-account");
        // 新名找不到：不找回它，照旧即时迁移
        Fixture fixture = new Fixture();
        fixture.uidHolders.add(padded);
        assertSame(fixture.created.model, fixture.user.getLocalUser(fixture.realm));
        assertEquals(1, fixture.uidSearches);
        assertEquals(1, fixture.addCalls);
        // 新名被非关联账号占着：同样不找回它
        Fixture taken = new Fixture();
        taken.existing = new LocalUser(null, null);
        taken.uidHolders.add(padded);
        assertNull(taken.user.getLocalUser(taken.realm));
        assertEquals(1, taken.uidSearches);
        assertEquals(0, taken.addCalls);
        assertEquals(0, padded.writes);
    }

    private static LocalUser account(String federationLink, String uid, String id) {
        LocalUser account = new LocalUser(federationLink, uid);
        account.id = id;
        return account;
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
        boolean duplicateEmailsAllowed;
        final RealmModel realm = proxy(RealmModel.class, (object, method, args) -> {
            if (method.getName().equals("isDuplicateEmailsAllowed")) {
                return duplicateEmailsAllowed;
            }
            throw new AssertionError("不应调用 Realm: " + method.getName());
        });
        final LocalUser created = new LocalUser(null, null);
        // 本地库中按号码能查到的其他账户
        final List<LocalUser> phoneOwners = new ArrayList<>();
        final UserData user;
        LocalUser existing;
        // 按邮箱能查到的本地账户
        LocalUser emailOwner;
        // 本地库按 ucenter-uid 查到的账户
        final List<LocalUser> uidHolders = new ArrayList<>();
        int uidSearches;
        boolean uidSearchClosed;
        ModelDuplicateException duplicate;
        int lookupCalls;
        int addCalls;
        int phoneSearches;
        int emailLookups;
        int cacheEvictions;
        // UCenter 中按号码精确查询的归属结果；默认唯一持有人就是本人
        PhoneOwnership ucenterOwner = PhoneOwnership.of(UID);
        int ownerLookups;

        Fixture() {
            this(component());
        }

        Fixture(ComponentModel component) {
            UserProvider localStorage = proxy(UserProvider.class, (object, method, args) -> {
                assertSame(realm, args[0]);
                if (method.getName().equals("searchForUserByUserAttributeStream") && "ucenter-uid".equals(args[1])) {
                    // 按 uid 找回：原样返回数据库查到的账号（数据库按排序规则比较，可能带回值只在排序规则下相等的）
                    assertEquals(UID, args[2]);
                    uidSearches++;
                    return uidHolders.stream().map(local -> local.model).onClose(() -> uidSearchClosed = true);
                }
                if (method.getName().equals("searchForUserByUserAttributeStream")) {
                    // 与真实本地库一致：结果包含刚创建的用户自身
                    assertEquals("phoneNumber", args[1]);
                    phoneSearches++;
                    return Stream.concat(Stream.of(created), phoneOwners.stream())
                            .filter(local -> args[2].equals(local.attributes.get("phoneNumber")))
                            .map(local -> local.model);
                }
                if (method.getName().equals("getUserById")) {
                    // 同步规则按 ID 取本地库里的真实用户
                    return created.id.equals(args[1]) ? created.model : null;
                }
                if (method.getName().equals("getUserByEmail")) {
                    assertEquals("alice@example.com", args[1]);
                    emailLookups++;
                    return emailOwner == null ? null : emailOwner.model;
                }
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
            UserCache userCache = proxy(UserCache.class, (object, method, args) -> {
                assertEquals("evict", method.getName());
                assertSame(created.model, args[1]);
                cacheEvictions++;
                return null;
            });
            KeycloakSession session = proxy(KeycloakSession.class, (object, method, args) -> {
                if (method.getName().equals("getProvider") && args.length == 1
                        && args[0] == DatastoreProvider.class) {
                    return datastore;
                }
                if (method.getName().equals("getProvider") && args.length == 1 && args[0] == UserCache.class) {
                    return userCache;
                }
                throw new AssertionError("意外的会话调用: " + method.getName());
            });
            PhoneNumberSync phoneNumberSync = new PhoneNumberSync(session, new UCenterConfig(component),
                    PROVIDER_ID, phone -> {
                        ownerLookups++;
                        return ucenterOwner;
                    });
            user = new UserData(session, realm, component, phoneNumberSync);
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
        String id = "local-user";
        String federationLink;
        ModelDuplicateException emailConflict;
        int writes;
        boolean verifiedPhoneWritten;

        LocalUser(String federationLink, String uid) {
            this.federationLink = federationLink;
            attributes.put("ucenter-uid", uid);
            model = proxy(UserModel.class, (object, method, args) -> {
                switch (method.getName()) {
                    case "getId":
                        return id;
                    case "getFederationLink":
                        return this.federationLink;
                    case "getFirstAttribute":
                        return attributes.get((String) args[0]);
                    case "getAttributeStream":
                        return Stream.ofNullable(attributes.get((String) args[0]));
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
                    case "removeAttribute":
                        writes++;
                        attributes.remove((String) args[0]);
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
