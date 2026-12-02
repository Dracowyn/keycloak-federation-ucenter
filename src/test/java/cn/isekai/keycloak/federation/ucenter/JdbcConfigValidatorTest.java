package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("JDBC URL 与表前缀的白名单校验")
class JdbcConfigValidatorTest {
    private static final String BASE = "jdbc:mysql://db.example.com:3306/ucenter";

    /**
     * 参数：说明、URL、表前缀、期望提示里出现的片段（null 表示应当通过）。
     * 不合规用例里的主机名与口令都带 evil / s3cret，断言提示里不会出现。
     */
    static Stream<Arguments> cases() {
        return Stream.of(
                Arguments.of("Factory 默认值", factoryDefaultUrl(), "uc_", null),
                Arguments.of("多主机、TLS 与超时参数、空前缀", "jdbc:mysql://db1.example.com:3306,db2.example.com/ucenter"
                        + "?sslMode=VERIFY_IDENTITY&tlsVersions=TLSv1.3&connectTimeout=5000&socketTimeout=20000", "", null),
                Arguments.of("参数名大小写不敏感、前缀缺省", BASE + "?USESSL=false&serverTimezone=Asia/Shanghai", null, null),
                Arguments.of("32 位前缀", BASE, "a".repeat(32), null),
                Arguments.of("主机段携带属性", "jdbc:mysql://(host=evil.example.com,allowLoadLocalInfile=true)/ucenter",
                        "uc_", "主机部分"),
                Arguments.of("address= 写法", "jdbc:mysql://address=(host=evil.example.com)(allowLoadLocalInfile=true)/ucenter",
                        "uc_", "主机部分"),
                Arguments.of("主机段带口令", "jdbc:mysql://root:s3cret@evil.example.com/ucenter", "uc_", "主机部分"),
                Arguments.of("allowLoadLocalInfile", BASE + "?allowLoadLocalInfile=true", "uc_", "allowLoadLocalInfile"),
                Arguments.of("URL 编码的参数名", BASE + "?allow%4CoadLocalInfile=true", "uc_", "URL 编码"),
                Arguments.of("useConfigs", BASE + "?useConfigs=s3cret", "uc_", "useConfigs"),
                Arguments.of("读文件的参数", BASE + "?trustCertificateKeyStoreUrl=file:/s3cret", "uc_", "trustCertificateKeyStoreUrl"),
                Arguments.of("参数重复", BASE + "?useSSL=false&usessl=true", "uc_", "重复"),
                Arguments.of("缺数据库名", "jdbc:mysql://evil.example.com:3306", "uc_", "数据库名"),
                Arguments.of("loadbalance 协议", "jdbc:mysql:loadbalance://evil.example.com,db.example.com/ucenter",
                        "uc_", "jdbc:mysql:// 开头"),
                Arguments.of("H2 内存库", "jdbc:h2:mem:s3cret", "uc_", "jdbc:mysql:// 开头"),
                Arguments.of("带反引号的前缀", BASE, "uc_`", "表前缀"),
                Arguments.of("33 位前缀", BASE, "a".repeat(33), "表前缀"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    @DisplayName("保存配置时按白名单放行或拒绝，提示说明不合规项且不回显 URL 与参数值")
    void validatesUrlAndTablePrefix(String description, String url, String tablePrefix, String expectedFragment) {
        ComponentModel model = new ComponentModel();
        model.getConfig().putSingle("jdbc-url", url);
        model.getConfig().putSingle("table-prefix", tablePrefix);
        UCenterFederationProviderFactory factory = new UCenterFederationProviderFactory();

        if (expectedFragment == null) {
            assertDoesNotThrow(() -> factory.validateConfiguration(null, null, model));
            return;
        }
        String message = assertThrows(ComponentValidationException.class,
                () -> factory.validateConfiguration(null, null, model)).getMessage();
        assertTrue(message.contains(expectedFragment), message);
        assertFalse(message.contains(url), message);
        assertFalse(message.contains("evil") || message.contains("s3cret") || message.contains("=true"), message);
    }

    private static String factoryDefaultUrl() {
        return new UCenterFederationProviderFactory().getConfigProperties().stream()
                .filter(property -> UCenterConfig.KEY_JDBC_URL.equals(property.getName()))
                .map(ProviderConfigProperty::getDefaultValue)
                .map(String.class::cast)
                .findFirst()
                .orElseThrow();
    }
}
