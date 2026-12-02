package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.provider.ProviderConfigProperty;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("UCenterConfig 配置读取")
class UCenterConfigTest {

    @Test
    @DisplayName("信任 UCenter 手机号：缺少配置键时视为未开启，值为 true 时开启，管理台默认关闭")
    void phoneNumberTrustedDefaultsToFalse() {
        ComponentModel model = new ComponentModel();
        assertFalse(new UCenterConfig(model).getPhoneNumberTrusted());

        model.getConfig().putSingle("phone-number-trusted", "true");
        assertTrue(new UCenterConfig(model).getPhoneNumberTrusted());

        model.getConfig().putSingle("phone-number-trusted", "false");
        assertFalse(new UCenterConfig(model).getPhoneNumberTrusted());

        ProviderConfigProperty property = new UCenterFederationProviderFactory().getConfigProperties().stream()
                .filter(p -> "phone-number-trusted".equals(p.getName()))
                .findFirst().orElseThrow();
        assertEquals(ProviderConfigProperty.BOOLEAN_TYPE, property.getType());
        assertEquals(false, property.getDefaultValue());
    }
}
