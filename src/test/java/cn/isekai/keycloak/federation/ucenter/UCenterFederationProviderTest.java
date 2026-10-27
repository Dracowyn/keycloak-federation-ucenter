package cn.isekai.keycloak.federation.ucenter;

import cn.isekai.keycloak.federation.ucenter.model.UserData;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.*;

import java.lang.reflect.Proxy;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class UCenterFederationProviderTest {
    private final Map<String, String> attributes = new HashMap<>(Map.of("ucenter-uid", "101"));
    private final List<CredentialModel> credentials = new ArrayList<>();
    private String federationLink = "provider";
    private boolean removalFails;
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
            case "getFederationLink": return federationLink;
            case "credentialManager": return credentialManager;
            case "getFirstAttribute": return attributes.get(args[0]);
            case "setSingleAttribute": attributes.put((String) args[0], (String) args[1]); return null;
            default: throw new AssertionError(name);
        }
    });

    private UCenterFederationProvider provider(boolean fullSync) {
        ComponentModel model = new ComponentModel();
        model.setId("provider");
        model.getConfig().putSingle("jdbc-url", "jdbc:unused:provider-tests");
        model.getConfig().putSingle("db-user", "test");
        model.getConfig().putSingle("ucenter-170", "true");
        model.getConfig().putSingle("full-sync", String.valueOf(fullSync));
        model.getConfig().putSingle("phone-number-verified", "true");
        upstream = new UserData(null, realm, model) {
            @Override public boolean validatePassword(String password) { return upstreamPassword.equals(password); }
        };
        upstream.setUserId("101"); upstream.setPhoneNumber("+1 2025550101");
        return new UCenterFederationProvider(null, model, null) {
            @Override public UserData getUser(String column, int uid, RealmModel r) { return upstream; }
        };
    }

    private void localPassword(String id) {
        CredentialModel credential = new CredentialModel();
        credential.setType("password"); credential.setId(id); credentials.add(credential);
    }

    @Test
    void rejectedUpstreamPasswordRemovesEveryLocalFallbackBeforeReturningFalse() {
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
        var p = provider(true); attributes.put("phoneNumber", "+1 2025550199");
        attributes.put("phoneNumberVerified", "false");
        assertTrue(p.isValid(realm, user, UserCredentialModel.password("new-password")));
        assertEquals("+1 2025550199", attributes.get("phoneNumber"));
        assertEquals("false", attributes.get("phoneNumberVerified"));
    }

    @FunctionalInterface private interface Calls { Object call(String name, Object[] args); }
    private static <T> T proxy(Class<T> type, Calls calls) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (p, m, args) -> calls.call(m.getName(), args)));
    }
}
