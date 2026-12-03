package cn.isekai.keycloak.federation.ucenter;

import cn.isekai.keycloak.federation.ucenter.DbConnectionManager.UCenterVersion;
import cn.isekai.keycloak.federation.ucenter.PhoneNumberSync.PhoneOwnership;
import cn.isekai.keycloak.federation.ucenter.model.UserData;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.component.ComponentModel;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.*;
import org.keycloak.storage.DatastoreProvider;
import org.keycloak.storage.ReadOnlyException;
import org.keycloak.storage.datastore.DefaultDatastoreProvider;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.SQLException;
import java.util.*;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class UCenterFederationProviderTest {
    private static final String PHONE = "+1 2025550101";
    private static final String NEW_PHONE = "+1 2025550102";
    private static final String USER_SET_PHONE = "+1 2025550199";
    private final Map<String, String> attributes = new HashMap<>(Map.of("ucenter-uid", "101"));
    // UCenter 中按号码精确查询到的唯一持有人 uid；不在表里表示没有持有人或一号多人；ownerQueryFails 模拟查询失败
    private final Map<String, String> ucenterOwners = new HashMap<>(Map.of(PHONE, "101"));
    private boolean ownerQueryFails;
    // sync 按 ID 从本地库取真实用户的次数
    private int localLookups;
    // 按号码查找时，UserData.getLocalUser 是否刚即时迁移建了这个用户
    private boolean jitCreated;
    private final Map<String, String> extraConfig = new HashMap<>();
    // 本地库中按号码能查到的其他账户
    private final List<UserModel> phoneOwners = new ArrayList<>();
    // 被要求从 Keycloak 用户缓存失效的用户
    private final List<UserModel> evicted = new ArrayList<>();
    private final List<CredentialModel> credentials = new ArrayList<>();
    private String federationLink = "provider";
    private boolean removalFails;
    // 导入用户校验按 uid 回读 UCenter 的次数；ucenterDown 模拟拿不到连接
    private int uidQueries;
    private boolean ucenterDown;
    // 版本探测的结果与次数
    private UCenterVersion version = UCenterVersion.UCENTER_170;
    private int versionProbes;
    private String upstreamPassword = "new-password";
    private UserData upstream;
    private final RealmModel realm = proxy(RealmModel.class, (name, args) -> null);
    private final SubjectCredentialManager credentialManager = proxy(SubjectCredentialManager.class, (name, args) -> {
        switch (name) {
            case "getStoredCredentialsByTypeStream":
                return credentials.stream().filter(c -> args[0].equals(c.getType()));
            case "removeStoredCredentialById":
                return !removalFails && credentials.removeIf(c -> args[0].equals(c.getId()));
            case "updateCredential":
                CredentialModel c = new CredentialModel();
                c.setId("migrated"); c.setType("password"); credentials.add(c);
                return true;
            default: throw new AssertionError(name);
        }
    });
    private final UserModel user = proxy(UserModel.class, (name, args) -> {
        switch (name) {
            case "getId": return "local-101";
            case "getFederationLink": return federationLink;
            case "credentialManager": return credentialManager;
            case "getFirstAttribute": return attributes.get(args[0]);
            case "getAttributeStream": return Stream.ofNullable(attributes.get(args[0]));
            case "getAttributes": {
                Map<String, List<String>> all = new HashMap<>();
                attributes.forEach((key, value) -> all.put(key, List.of(value)));
                return all;
            }
            case "setSingleAttribute": attributes.put((String) args[0], (String) args[1]); return null;
            case "removeAttribute": attributes.remove(args[0]); return null;
            default: throw new AssertionError(name);
        }
    });

    @BeforeEach
    void closeCircuitBreakers() {
        // 熔断状态是 static 的，按组件 ID 跨用例共享
        UCenterFederationProvider.resetCircuitBreakers();
    }

    private UCenterFederationProvider provider(boolean fullSync) {
        ComponentModel model = new ComponentModel();
        model.setId("provider");
        model.getConfig().putSingle("jdbc-url", "jdbc:unused:provider-tests");
        model.getConfig().putSingle("db-user", "test");
        model.getConfig().putSingle("ucenter-170", "true");
        model.getConfig().putSingle("full-sync", String.valueOf(fullSync));
        model.getConfig().putSingle("phone-number-verified", "true");
        extraConfig.forEach(model.getConfig()::putSingle);
        upstream = new UserData(null, realm, model, null) {
            @Override public boolean validatePassword(String password) { return upstreamPassword.equals(password); }
            @Override public UserModel getLocalUser(RealmModel r) { return user; }
            @Override public boolean isLocalUserCreated() { return jitCreated; }
        };
        upstream.setUserId("101");
        // 与生产一致：只有开启手机号同步才会读 UCenter 号码，否则保持「未读」
        if ("true".equals(extraConfig.get("phone-number-enabled"))) {
            upstream.setPhoneNumber(PHONE);
        }
        var p = new UCenterFederationProvider(null, model) {
            @Override UCenterVersion probeUCenterVersion() {
                versionProbes++;
                return version;
            }
            @Override public UserData getUser(UCenterFederationProvider.LookupColumn column, int uid, RealmModel r) {
                return upstream;
            }
            @Override UserData getUserByPhoneNumber(String areaCode, String number, RealmModel r) { return upstream; }
            @Override Optional<UserData> findUserByUid(int uid, RealmModel r) throws SQLException {
                uidQueries++;
                if (ucenterDown) throw new SQLException("connection unavailable");
                return Optional.ofNullable(upstream);
            }
        };
        p.phoneNumberSync = new PhoneNumberSync(p.config, "provider",
                phone -> ownerQueryFails ? PhoneOwnership.UNKNOWN : PhoneOwnership.of(ucenterOwners.get(phone)),
                (r, phone) -> phoneOwners.stream().filter(owner -> phone.equals(owner.getFirstAttribute("phoneNumber"))),
                (r, id) -> {
                    localLookups++;
                    return "local-101".equals(id) ? user : null;
                },
                (r, u) -> evicted.add(u));
        return p;
    }

    /** 模拟 infinispan 的缓存 UserAdapter：不是隐藏视图本身，读写都转给它（updated 由 getDelegateForUpdate 经 validate 取得）。 */
    private static UserModel cacheAdapterOver(UserModel delegate) {
        return (UserModel) Proxy.newProxyInstance(UserModel.class.getClassLoader(), new Class<?>[]{UserModel.class},
                (proxy, method, args) -> {
                    try {
                        return method.invoke(delegate, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }

    /** 其他本地账户：只允许读取，任何写入都会让测试失败。 */
    private Map<String, String> phoneOwner(String id, String verified) {
        Map<String, String> ownerAttributes = new HashMap<>(Map.of("phoneNumber", PHONE, "phoneNumberVerified", verified));
        phoneOwners.add(proxy(UserModel.class, (name, args) -> {
            switch (name) {
                case "getId": return id;
                case "getFederationLink": return null;
                case "getFirstAttribute": return ownerAttributes.get(args[0]);
                case "getAttributeStream": return Stream.ofNullable(ownerAttributes.get(args[0]));
                default: throw new AssertionError("不应改动其他账户: " + name);
            }
        }));
        return ownerAttributes;
    }

    /** 本插件联邦的另一个用户：仍以插件写入的 PHONE 保持已验证，可被撤销。 */
    private Map<String, String> staleHolder(String id, String uid) {
        Map<String, String> holderAttributes = new HashMap<>(Map.of("ucenter-uid", uid, "phoneNumber", PHONE,
                "ucenter-phone", PHONE, "phoneNumberVerified", "true"));
        phoneOwners.add(proxy(UserModel.class, (name, args) -> {
            switch (name) {
                case "getId": return id;
                case "getFederationLink": return "provider";
                case "getFirstAttribute": return holderAttributes.get(args[0]);
                case "getAttributeStream": return Stream.ofNullable(holderAttributes.get(args[0]));
                case "setSingleAttribute": holderAttributes.put((String) args[0], (String) args[1]); return null;
                default: throw new AssertionError(name);
            }
        }));
        return holderAttributes;
    }

    /** 本用户持有插件写入且已验证的 PHONE。 */
    private void verifiedManagedPhone() {
        attributes.put("phoneNumber", PHONE);
        attributes.put("ucenter-phone", PHONE);
        attributes.put("phoneNumberVerified", "true");
    }

    private void localPassword(String id) {
        CredentialModel credential = new CredentialModel();
        credential.setType("password"); credential.setId(id); credentials.add(credential);
    }

    @Test
    void rejectedUpstreamPasswordRemovesEveryLocalFallbackBeforeReturningFalse() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true); localPassword("old"); localPassword("older");
        CredentialModel otp = new CredentialModel(); otp.setId("otp"); otp.setType("otp"); credentials.add(otp);
        assertFalse(p.isValid(realm, user, UserCredentialModel.password("old-password")));
        assertEquals(List.of(otp), credentials);
        assertNull(attributes.get("phoneNumberVerified"));
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals(List.of(otp), credentials);
        assertEquals("true", attributes.get("phoneNumberVerified"));
    }

    @Test
    void upstreamUnavailableOrCorruptIdentityCannotFallBackToLocalPassword() {
        var p = provider(true); localPassword("old"); upstream = null;
        assertFalse(p.isValid(realm, user, UserCredentialModel.password("old-password")));
        assertTrue(credentials.isEmpty());
        localPassword("old"); attributes.put("ucenter-uid", "invalid");
        assertFalse(p.isValid(realm, user, UserCredentialModel.password("old-password")));
        assertTrue(credentials.isEmpty());
    }

    @Test
    void failureToInvalidateLocalPasswordAbortsRatherThanAllowingFallback() {
        var p = provider(true); localPassword("old"); removalFails = true;
        assertThrows(ModelException.class, () -> p.isValid(realm, user, UserCredentialModel.password("old-password")));
    }

    @Test
    void oneTimeMigrationKeepsLocalPasswordAuthoritative() {
        var p = provider(false);
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        upstreamPassword = "upstream-changed";
        assertFalse(p.isValid(realm, user, UserCredentialModel.password("upstream-changed")));
        assertEquals("migrated", credentials.get(0).getId());
    }

    @Test
    void foreignProviderAndOtherCredentialTypesCannotModifyPasswordOrPhone() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true); localPassword("old"); federationLink = "foreign";
        assertFalse(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        federationLink = "provider";
        CredentialInput otp = proxy(CredentialInput.class, (name, args) -> name.equals("getType") ? "otp" : null);
        assertFalse(p.isValid(realm, user, otp));
        assertEquals("old", credentials.get(0).getId());
        assertNull(attributes.get("phoneNumber"));
    }

    @Test
    void successfulAuthenticationDoesNotOverwriteUserChangedPhone() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true); attributes.put("phoneNumber", "+1 2025550199");
        attributes.put("phoneNumberVerified", "false");
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals("+1 2025550199", attributes.get("phoneNumber"));
        assertEquals("false", attributes.get("phoneNumberVerified"));
    }

    @Test
    void passwordLoginDoesNotVerifyPhoneAlreadyVerifiedByAnotherLocalAccount() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true);
        Map<String, String> owner = phoneOwner("other-user", "true");
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        assertNull(attributes.get("phoneNumberVerified"));
        assertEquals("true", owner.get("phoneNumberVerified"));
        // 对方不再持有已验证号码后，再次密码登录照常标记
        owner.put("phoneNumberVerified", "false");
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals("true", attributes.get("phoneNumberVerified"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void phoneLookupClaimsMatchingPhoneAndVerifiesOnlyWhenTrusted(boolean trusted) {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", String.valueOf(trusted));
        var p = provider(false);
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "false");
        assertEquals(List.of(user), p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).toList());
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        assertEquals(trusted ? "true" : null, attributes.get("phoneNumberVerified"));
    }

    @Test
    void phoneUnboundInKeycloakIsNeitherReturnedByLookupNorBackfilledByLogin() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", "true");
        var p = provider(true);
        attributes.put("ucenter-phone", PHONE);
        assertEquals(0, p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).count());
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertNull(attributes.get("phoneNumber"));
        assertNull(attributes.get("phoneNumberVerified"));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
    }

    @Test
    void userCacheIsEvictedOnlyWhenSyncWritesAttributes() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", "true");
        var p = provider(false);
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "false");
        assertEquals(1, p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).count());
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertEquals(List.of(user), evicted);
        // 已验证且已有标记的用户再次查找：没有改动，不让缓存失效
        assertEquals(1, p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).count());
        attributes.put("phoneNumber", "+1 2025550199");
        assertEquals(0, p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).count());
        assertEquals(List.of(user), evicted);
    }

    @Test
    void managedPhoneFollowsUpstreamChangeAndRemovalButUserChangedPhoneWins() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-verified", "false");
        var p = provider(true);
        verifiedManagedPhone();
        // UCenter 换号：跟随上游，旧号码的验证不沿用到新号码
        upstream.setPhoneNumber(NEW_PHONE);
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals(NEW_PHONE, attributes.get("phoneNumber"));
        assertEquals(NEW_PHONE, attributes.get("ucenter-phone"));
        assertNull(attributes.get("phoneNumberVerified"));
        // UCenter 删除号码：删除本地号码、验证状态与标记
        attributes.put("phoneNumberVerified", "true");
        upstream.setPhoneNumber(null);
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertFalse(attributes.containsKey("phoneNumber"));
        assertFalse(attributes.containsKey("phoneNumberVerified"));
        assertFalse(attributes.containsKey("ucenter-phone"));
        // 用户在 Keycloak 改过号码（本地 != 标记）：不跟随上游
        attributes.put("phoneNumber", USER_SET_PHONE);
        attributes.put("ucenter-phone", PHONE);
        attributes.put("phoneNumberVerified", "true");
        upstream.setPhoneNumber(NEW_PHONE);
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals(USER_SET_PHONE, attributes.get("phoneNumber"));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertEquals(List.of(user, user), evicted);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void trustedPhoneLookupRevokesStaleHolderStillVerifiedWithPluginWrittenNumber(boolean trusted) {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", String.valueOf(trusted));
        var p = provider(false);
        Map<String, String> stale = staleHolder("stale-user", "202");
        assertEquals(List.of(user), p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).toList());
        assertEquals(PHONE, attributes.get("phoneNumber"));
        // 信任开启：UCenter 表明号码只属于 uid 101，撤销 uid 202 的验证后本人才能标记；未开启时不动别人
        assertEquals(trusted ? "false" : "true", stale.get("phoneNumberVerified"));
        assertEquals(PHONE, stale.get("phoneNumber"));
        assertEquals(trusted ? "true" : null, attributes.get("phoneNumberVerified"));
        assertEquals(trusted ? 2 : 1, evicted.size());
        assertSame(user, evicted.get(evicted.size() - 1));
    }

    @Test
    void externallyRevokedVerificationIsNeverRestoredButLegacyFalseIsClaimed() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", "true");
        var p = provider(true);
        // 旧版本即时迁移写过 "false" 且没有标记：首次认领，按信任规则标记
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "false");
        assertEquals(1, p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).count());
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        // phone-provider 把号码验证给了别的账户，先把本账户写成 "false"；之后查找、密码登录都不改回
        attributes.put("phoneNumberVerified", "false");
        assertEquals(1, p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).count());
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertSame(user, p.validate(realm, user));
        assertEquals("false", attributes.get("phoneNumberVerified"));
    }

    @Test
    void validateFollowsUpstreamOrRevokesWhenUCenterNoLongerHoldsTheVerifiedNumber() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", "true");
        var p = provider(false);
        // 新号码在 UCenter 只属于本人，但校验发生在旧号码的搜索结果里，不在这里标记
        ucenterOwners.put(NEW_PHONE, "101");
        verifiedManagedPhone();
        upstream.setPhoneNumber(NEW_PHONE);
        assertSame(user, p.validate(realm, user));
        assertEquals(NEW_PHONE, attributes.get("phoneNumber"));
        assertEquals(NEW_PHONE, attributes.get("ucenter-phone"));
        assertNull(attributes.get("phoneNumberVerified"));
        // UCenter 删除号码
        verifiedManagedPhone();
        upstream.setPhoneNumber(null);
        assertSame(user, p.validate(realm, user));
        assertFalse(attributes.containsKey("phoneNumber"));
        assertFalse(attributes.containsKey("ucenter-phone"));
        assertFalse(attributes.containsKey("phoneNumberVerified"));
        // UCenter 行已不存在：显式撤销
        verifiedManagedPhone();
        upstream = null;
        assertSame(user, p.validate(realm, user));
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(3, uidQueries);
        assertEquals(List.of(user, user, user), evicted);
    }

    @Test
    void validateQueriesUCenterOnlyForVerifiedManagedPhoneAndHidesVerificationWhenUnavailable() {
        verifiedManagedPhone();
        // 未开启手机号同步
        assertSame(user, provider(false).validate(realm, user));
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(false);
        // 未验证 / 号码由用户改过 / 其他联邦组件的用户
        attributes.remove("phoneNumberVerified");
        assertSame(user, p.validate(realm, user));
        attributes.put("phoneNumberVerified", "true");
        attributes.put("ucenter-phone", USER_SET_PHONE);
        assertSame(user, p.validate(realm, user));
        attributes.put("ucenter-phone", PHONE);
        federationLink = "foreign";
        assertSame(user, p.validate(realm, user));
        assertEquals(0, uidQueries);
        // 拿不到连接：不写属性、不返回 null，返回本次请求内隐藏验证状态的视图，并让缓存失效以便按号码搜索拿到这个视图
        federationLink = "provider";
        ucenterDown = true;
        UserModel loaded = p.validate(realm, user);
        assertNotSame(user, loaded);
        assertNull(loaded.getFirstAttribute("phoneNumberVerified"));
        assertEquals(1, uidQueries);
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertEquals(List.of(user), evicted);
    }

    @Test
    void validateClaimsMatchingVerifiedPhoneWithoutMarkerAndRevokesItOtherwise() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(false);
        // 升级前已验证、没有标记：与 UCenter 一致就认领，保留已验证
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "true");
        assertSame(user, p.validate(realm, user));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        // 不一致：撤销，标记写成 released，号码留给用户。
        // 上一步已记下「已看过」，要重新模拟升级前的数据须连它一起去掉，否则按「看过之后才验证」不复核
        attributes.put("phoneNumber", USER_SET_PHONE); attributes.remove("ucenter-phone");
        attributes.remove(PhoneNumberSync.PHONE_CHECKED_ATTR);
        assertSame(user, p.validate(realm, user));
        assertEquals(USER_SET_PHONE, attributes.get("phoneNumber"));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        // 用户重新做短信验证后不再复核，也不再被撤销
        attributes.put("phoneNumberVerified", "true");
        assertSame(user, p.validate(realm, user));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        // 没有标记、未验证或显式 "false" 的不处理
        attributes.remove("ucenter-phone"); attributes.put("phoneNumberVerified", "false");
        assertSame(user, p.validate(realm, user));
        attributes.remove("phoneNumberVerified");
        assertSame(user, p.validate(realm, user));
        assertEquals(2, uidQueries);
        // UCenter 没有号码、UCenter 行已不存在：同样撤销（同样先去掉「已看过」，模拟升级前的数据）
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "true");
        attributes.remove(PhoneNumberSync.PHONE_CHECKED_ATTR);
        upstream.setPhoneNumber(null);
        assertSame(user, p.validate(realm, user));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        attributes.remove("ucenter-phone"); attributes.put("phoneNumberVerified", "true");
        attributes.remove(PhoneNumberSync.PHONE_CHECKED_ATTR);
        upstream = null;
        assertSame(user, p.validate(realm, user));
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        assertEquals(4, uidQueries);
        assertEquals(List.of(user, user, user, user), evicted);
    }

    @Test
    void validateHidesVerificationWithoutQueryingUCenterWhileTheCircuitIsOpen() {
        extraConfig.put("phone-number-enabled", "true");
        // 没有标记的已验证号码同样需要复核，读不到 UCenter 时同样隐藏
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "true");
        ucenterDown = true;
        UserModel first = provider(false).validate(realm, user);
        assertNotNull(first);
        assertNull(first.getFirstAttribute("phoneNumberVerified"));
        assertEquals(0, first.getAttributeStream("phoneNumberVerified").count());
        assertFalse(first.getAttributes().containsKey("phoneNumberVerified"));
        assertEquals(PHONE, first.getFirstAttribute("phoneNumber"));
        // 熔断期内：新会话的 provider 不再查 UCenter，也不探测版本
        ucenterDown = false;
        UserModel second = provider(false).validate(realm, user);
        assertNull(second.getFirstAttribute("phoneNumberVerified"));
        assertEquals(1, uidQueries);
        assertEquals(1, versionProbes);
        assertEquals(Map.of("ucenter-uid", "101", "phoneNumber", PHONE, "phoneNumberVerified", "true"), attributes);
        assertEquals(List.of(user, user), evicted);
        // 本请求经视图写过验证状态（如刚完成短信验证）后不再隐藏；这是插件看过之后的验证，同时记下「已看过」
        second.setSingleAttribute("phoneNumberVerified", "true");
        assertEquals("true", second.getFirstAttribute("phoneNumberVerified"));
        assertEquals("true", attributes.get(PhoneNumberSync.PHONE_CHECKED_ATTR));
        // 熔断结束后不再按升级前的数据复核，也不查 UCenter
        UCenterFederationProvider.resetCircuitBreakers();
        assertSame(user, provider(false).validate(realm, user));
        assertEquals(1, uidQueries);
        assertNull(attributes.get("ucenter-phone"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
    }

    @Test
    void passwordLoginOnHiddenViewFollowsUpstreamByTheRealVerificationState() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true);
        verifiedManagedPhone();
        ucenterDown = true;
        UserModel hidden = p.validate(realm, user);
        assertNull(hidden.getFirstAttribute("phoneNumberVerified"));
        // isValid 拿到的是套在隐藏视图外面的缓存适配器，读到的验证状态是 null
        UserModel cacheAdapter = cacheAdapterOver(hidden);
        assertNull(cacheAdapter.getFirstAttribute("phoneNumberVerified"));
        // 熔断期内 UCenter 已恢复且换了号：密码登录按真实状态跟随上游，旧号码的验证不沿用到新号码
        upstream.setPhoneNumber(NEW_PHONE);
        assertTrue(p.isValid(realm, cacheAdapter, UserCredentialModel.password("new-password")));
        assertEquals(NEW_PHONE, attributes.get("phoneNumber"));
        assertEquals(NEW_PHONE, attributes.get("ucenter-phone"));
        assertNull(attributes.get("phoneNumberVerified"));
        assertEquals(1, localLookups);
    }

    @Test
    void validateTreatsVersionProbeFailureAsFailureButSkipsConfirmedLegacy() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("ucenter-170", "false");
        verifiedManagedPhone();
        // 确认是旧版本：没有号码列，不复核
        version = UCenterVersion.LEGACY;
        assertSame(user, provider(false).validate(realm, user));
        // 探测失败：不能当成旧版本，按读取失败处理
        version = UCenterVersion.UNKNOWN;
        UserModel loaded = provider(false).validate(realm, user);
        assertNull(loaded.getFirstAttribute("phoneNumberVerified"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        // 探测失败记入熔断：熔断期内不再探测
        version = UCenterVersion.UCENTER_170;
        assertNull(provider(false).validate(realm, user).getFirstAttribute("phoneNumberVerified"));
        assertEquals(2, versionProbes);
        assertEquals(0, uidQueries);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void verificationDoneAfterThePluginHasSeenTheUserIsNotRevoked(boolean seenByValidate) {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true);
        upstream.setPhoneNumber(null);
        // 插件看到这个用户时，他还没有已验证的号码：导入用户校验或密码登录后的同步都记下「已看过」
        if (seenByValidate) {
            assertSame(user, p.validate(realm, user));
        } else {
            assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        }
        assertEquals("true", attributes.get(PhoneNumberSync.PHONE_CHECKED_ATTR));
        // 之后用户在 Keycloak 里绑定并短信验证了 UCenter 没有的号码：没有标记，但不是升级前的数据
        attributes.put("phoneNumber", USER_SET_PHONE);
        attributes.put("phoneNumberVerified", "true");
        assertSame(user, provider(false).validate(realm, user));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertNull(attributes.get("ucenter-phone"));
        // 不需要复核，不为此查 UCenter
        assertEquals(0, uidQueries);
    }

    @Test
    void passwordLoginLeavesPreUpgradeVerificationForTheRecheck() {
        extraConfig.put("phone-number-enabled", "true");
        var p = provider(true);
        // 升级前的 "true"：号码与 UCenter 一致，但 UCenter 里一号多人
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "true");
        ucenterOwners.remove(PHONE);
        ucenterDown = true;
        UserModel hidden = p.validate(realm, user);
        assertNull(hidden.getFirstAttribute("phoneNumberVerified"));
        // 复核没能完成，密码登录经缓存适配器进来：既不认领，也不记「已看过」
        assertTrue(p.isValid(realm, cacheAdapterOver(hidden), UserCredentialModel.password("new-password")));
        assertEquals(Map.of("ucenter-uid", "101", "phoneNumber", PHONE, "phoneNumberVerified", "true"), attributes);
        // 熔断结束后照常复核：UCenter 不只把这个号码给了本人，撤销
        UCenterFederationProvider.resetCircuitBreakers();
        ucenterDown = false;
        assertSame(user, provider(false).validate(realm, user));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals(2, uidQueries);
    }

    @Test
    void unmarkedVerificationIsHiddenWhenTheOwnerQueryFailsAndRevokedWhenAnotherUidHoldsIt() {
        extraConfig.put("phone-number-enabled", "true");
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "true");
        // 归属查询失败：按「复核没能完成」处理，隐藏、不撤销、不记「已看过」，并记入熔断
        ownerQueryFails = true;
        UserModel hidden = provider(false).validate(realm, user);
        assertNotSame(user, hidden);
        assertNull(hidden.getFirstAttribute("phoneNumberVerified"));
        assertEquals(Map.of("ucenter-uid", "101", "phoneNumber", PHONE, "phoneNumberVerified", "true"), attributes);
        assertNotSame(user, provider(false).validate(realm, user));
        assertEquals(1, uidQueries);
        // 熔断结束，号码在 UCenter 只属于另一个 uid：撤销
        UCenterFederationProvider.resetCircuitBreakers();
        ownerQueryFails = false;
        ucenterOwners.put(PHONE, "202");
        assertSame(user, provider(false).validate(realm, user));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        assertEquals(2, uidQueries);
    }

    @Test
    void hiddenViewRefusesRevocationButAcceptsVerification() {
        extraConfig.put("phone-number-enabled", "true");
        verifiedManagedPhone();
        ucenterDown = true;
        UserModel hidden = provider(false).validate(realm, user);
        // phone-provider 把号码验证给别的账户时会对同号码账户写 "false"：隐藏期间拒绝，真实的验证状态不变
        assertThrows(ReadOnlyException.class, () -> hidden.setSingleAttribute("phoneNumberVerified", "false"));
        assertThrows(ReadOnlyException.class, () -> hidden.setAttribute("phoneNumberVerified", List.of("false")));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertNull(hidden.getFirstAttribute("phoneNumberVerified"));
        // 本人完成短信验证写 "true" 照常，之后不再隐藏，也就不再拒绝
        hidden.setSingleAttribute("phoneNumberVerified", "true");
        assertEquals("true", hidden.getFirstAttribute("phoneNumberVerified"));
        hidden.setSingleAttribute("phoneNumberVerified", "false");
        assertEquals("false", attributes.get("phoneNumberVerified"));
    }

    @Test
    void phoneLookupDoesNotSyncAJustMigratedUserTwice() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", "true");
        var p = provider(false);
        // 刚即时迁移的用户在建号时已同步过，查找时不再取本地用户、不再写号码
        jitCreated = true;
        assertEquals(List.of(user), p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).toList());
        assertEquals(0, localLookups);
        assertNull(attributes.get("phoneNumber"));
        assertTrue(evicted.isEmpty());
        // 已有的用户照常同步
        jitCreated = false;
        assertEquals(List.of(user), p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).toList());
        assertEquals(1, localLookups);
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
    }

    @Test
    void phoneLookupRecoversUserRenamedInDiscuzByUidAndSyncsThePhone() {
        extraConfig.put("phone-number-enabled", "true");
        extraConfig.put("phone-number-trusted", "true");
        var p = provider(false);
        // UCenter 行已是新名，本地账号仍是迁移时的旧名：按新名在本地找不到，按 ucenter-uid 找回
        List<String> localCalls = new ArrayList<>();
        UserProvider localStorage = proxy(UserProvider.class, (name, args) -> {
            localCalls.add(name);
            switch (name) {
                case "getUserByUsername": return null;
                case "searchForUserByUserAttributeStream":
                    assertEquals(List.of("ucenter-uid", "101"), List.of(args[1], args[2]));
                    return Stream.of(user);
                default: throw new AssertionError(name);
            }
        });
        KeycloakSession session = proxy(KeycloakSession.class, (name, args) -> {
            if (name.equals("getProvider") && args[0] == DatastoreProvider.class) {
                return new DefaultDatastoreProvider(null, null) {
                    @Override public UserProvider userLocalStorage() { return localStorage; }
                };
            }
            throw new AssertionError(name);
        });
        upstream = new UserData(session, realm, p.model, p.phoneNumberSync);
        upstream.setUserId("101");
        upstream.setUsername("renamed-in-discuz");
        upstream.setPhoneNumber(PHONE);

        assertEquals(List.of(user), p.searchForUserByUserAttributeStream(realm, "phoneNumber", PHONE).toList());
        // 没有新建账号、没有判断邮箱占用；找回的账号照常按同步规则写入号码并标记已验证
        assertEquals(List.of("getUserByUsername", "searchForUserByUserAttributeStream"), localCalls);
        assertEquals(1, localLookups);
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        assertEquals("true", attributes.get("phoneNumberVerified"));
    }

    @Test
    void validateRevokesCorruptUidButHidesUnreadablePhoneColumns() {
        extraConfig.put("phone-number-enabled", "true");
        verifiedManagedPhone();
        // 行读到了，但号码列没读出来（配置问题，可能是暂时的）：隐藏，不撤销
        var p = provider(false);
        ComponentModel component = new ComponentModel();
        component.setId("provider");
        upstream = new UserData(null, realm, component, null);
        upstream.setUserId("101");
        UserModel unreadable = p.validate(realm, user);
        assertNotSame(user, unreadable);
        assertNull(unreadable.getFirstAttribute("phoneNumberVerified"));
        assertEquals(1, uidQueries);
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertEquals(PHONE, attributes.get("ucenter-phone"));
        // ucenter-uid 不是数字：数据损坏，永远核实不了，不查 UCenter，直接撤销（不再隐藏，号码才转得出去）
        attributes.put("ucenter-uid", "not-a-number");
        assertSame(user, provider(false).validate(realm, user));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        assertEquals("true", attributes.get(PhoneNumberSync.PHONE_CHECKED_ATTR));
        assertEquals(1, uidQueries);
        // 属性是 "0101"，按 101 查回来的行 uid 是 "101"：同样是数据损坏，撤销
        verifiedManagedPhone();
        attributes.put("ucenter-uid", "0101");
        assertSame(user, provider(false).validate(realm, user));
        assertEquals("false", attributes.get("phoneNumberVerified"));
        assertEquals(PhoneNumberSync.RELEASED_MARKER, attributes.get("ucenter-phone"));
        assertEquals(PHONE, attributes.get("phoneNumber"));
        assertEquals(2, uidQueries);
    }

    @Test
    void verificationWrittenThroughTheHiddenViewIsNotRevokedAfterRecovery() {
        extraConfig.put("phone-number-enabled", "true");
        // 升级前的 "true"，UCenter 不可用：隐藏，不记「已看过」
        attributes.put("phoneNumber", PHONE); attributes.put("phoneNumberVerified", "true");
        ucenterDown = true;
        UserModel hidden = provider(false).validate(realm, user);
        assertNull(attributes.get(PhoneNumberSync.PHONE_CHECKED_ATTR));
        // 这段时间里用户经 phone-provider 换绑并验证了号码，写入经缓存适配器落到隐藏视图上
        UserModel cacheAdapter = cacheAdapterOver(hidden);
        cacheAdapter.setSingleAttribute("phoneNumber", USER_SET_PHONE);
        cacheAdapter.setSingleAttribute("phoneNumberVerified", "true");
        assertEquals("true", attributes.get(PhoneNumberSync.PHONE_CHECKED_ATTR));
        // UCenter 恢复后（UCenter 里仍是旧号码）：这是插件看过之后的验证，不复核，也不撤销
        UCenterFederationProvider.resetCircuitBreakers();
        ucenterDown = false;
        assertSame(user, provider(false).validate(realm, user));
        assertEquals("true", attributes.get("phoneNumberVerified"));
        assertEquals(USER_SET_PHONE, attributes.get("phoneNumber"));
        assertNull(attributes.get("ucenter-phone"));
        assertEquals(1, uidQueries);
    }

    @Test
    void maskPhoneNumberOnlyLogsNormalizedDigits() {
        assertEquals("+1 ******0101", UCenterFederationProvider.maskPhoneNumber(PHONE));
        assertEquals("+1 ******0101", UCenterFederationProvider.maskPhoneNumber(" +01  2025550101 "));
        // 本地号码可能是用户写的任意值：不合规的不输出任何原值，换行也带不进日志
        assertEquals("(invalid)", UCenterFederationProvider.maskPhoneNumber("+1 2025550101\nforged log line"));
        assertEquals("(invalid)", UCenterFederationProvider.maskPhoneNumber("+1 2025-550-101"));
        assertEquals("(invalid)", UCenterFederationProvider.maskPhoneNumber(PhoneNumberSync.RELEASED_MARKER));
        assertEquals("(none)", UCenterFederationProvider.maskPhoneNumber(null));
    }

    @Test
    void lookupColumnNamesMatchMembersColumns() {
        assertEquals("username", UCenterFederationProvider.LookupColumn.USERNAME.getColumn());
        assertEquals("email", UCenterFederationProvider.LookupColumn.EMAIL.getColumn());
        assertEquals("uid", UCenterFederationProvider.LookupColumn.UID.getColumn());
    }

    @FunctionalInterface private interface Calls { Object call(String name, Object[] args); }
    private static <T> T proxy(Class<T> type, Calls calls) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (p, m, args) -> calls.call(m.getName(), args)));
    }
}
