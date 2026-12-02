package cn.isekai.keycloak.federation.ucenter;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * JDBC URL 与表前缀的白名单校验，纯函数、无副作用
 * <p>
 * 两处使用：管理台保存配置时由 {@link UCenterFederationProviderFactory#validateConfiguration} 拒绝不合规的配置；
 * 绕过保存校验写入的配置（直接改库、升级前保存的旧配置）由 {@link DbConnectionManager#getInstance} 再校验一次，
 * 不合规时不建池。
 * <p>
 * 规则依据 Connector/J 9.7.0 的 {@code ConnectionUrlParser}：主机段除 host:port 外还接受 {@code user:pass@}、
 * {@code [...]} 子主机列表、{@code (key=value,...)} 与 {@code address=(key=value)...}，后两种能在主机段携带任意连接属性；
 * 查询参数名和参数值都先 URL 解码再使用，所以参数名里出现 % 一律拒绝。普通连接属性名在 Connector/J 里区分大小写，
 * 这里按不区分大小写比较白名单，只会更严。
 * <p>
 * 返回的说明只包含不合规的项目和参数名，不包含 URL 本身或任何参数值，可直接给管理台和日志使用。
 * 说明会经 Keycloak 的 MessageFormat 处理，不能出现单引号和花括号。
 */
final class JdbcConfigValidator {
    static final String URL_PREFIX = "jdbc:mysql://";
    static final int MAX_TABLE_PREFIX_LENGTH = 32;

    /**
     * 允许出现在 URL 查询串里的参数（Connector/J 的规范写法）。不收任何接受文件路径或 URL 的参数，
     * 也不收 useConfigs、allowLoadLocalInfile 这类会改变驱动读文件或加载外部配置行为的参数。
     */
    static final List<String> ALLOWED_PARAMETERS = List.of(
            "useSSL", "sslMode", "requireSSL", "verifyServerCertificate", "allowPublicKeyRetrieval", "tlsVersions",
            "serverTimezone", "connectionTimeZone", "characterEncoding", "useUnicode",
            "connectTimeout", "socketTimeout", "tcpKeepAlive", "autoReconnect");

    private static final Set<String> ALLOWED_LOWER_CASE = lowerCase(ALLOWED_PARAMETERS);
    private static final int MAX_PORT = 65535;
    // 主机名或 IPv4 地址，可带端口；不接受方括号、括号、@、= 等能携带属性或凭据的字符
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9._-]+(?::([0-9]{1,5}))?");
    private static final Pattern DATABASE = Pattern.compile("[A-Za-z0-9_$-]{1,64}");
    private static final Pattern PARAMETER_NAME = Pattern.compile("[A-Za-z][A-Za-z0-9]{0,63}");
    // 找出后面不是两位十六进制数的 %
    private static final Pattern BAD_PERCENT_ESCAPE = Pattern.compile("%(?![0-9A-Fa-f]{2})");
    private static final Pattern TABLE_PREFIX = Pattern.compile("[A-Za-z0-9_]{0," + MAX_TABLE_PREFIX_LENGTH + "}");

    private static final String HOST_PROBLEM = "JDBC URL 的主机部分只能写 host 或 host:port，多个主机用逗号分隔，"
            + "不能带用户名、口令、方括号、括号或属性";

    private JdbcConfigValidator() {
    }

    /**
     * 校验 JDBC URL 与表前缀
     *
     * @param jdbcUrl     JDBC URL
     * @param tablePrefix 表前缀，null 视为空
     * @return 第一个不合规项的中文说明；全部合规时返回 null
     */
    static String findProblem(String jdbcUrl, String tablePrefix) {
        String problem = checkJdbcUrl(jdbcUrl);
        return problem != null ? problem : checkTablePrefix(tablePrefix);
    }

    /**
     * 校验表前缀：只允许字母、数字、下划线，最长 {@value #MAX_TABLE_PREFIX_LENGTH} 个字符，允许为空
     *
     * @param tablePrefix 表前缀，null 视为空
     * @return 不合规时的中文说明，合规返回 null
     */
    static String checkTablePrefix(String tablePrefix) {
        if (tablePrefix == null || TABLE_PREFIX.matcher(tablePrefix).matches()) {
            return null;
        }
        return "表前缀只能包含字母、数字和下划线，最多 " + MAX_TABLE_PREFIX_LENGTH + " 个字符";
    }

    /**
     * 校验 JDBC URL：jdbc:mysql:// + 主机列表 + /数据库名 + 可选的白名单参数
     *
     * @param jdbcUrl JDBC URL
     * @return 不合规时的中文说明，合规返回 null
     */
    static String checkJdbcUrl(String jdbcUrl) {
        if (jdbcUrl == null || jdbcUrl.isEmpty()) {
            return "JDBC URL 不能为空";
        }
        if (!isVisibleAscii(jdbcUrl)) {
            return "JDBC URL 只能包含可见的 ASCII 字符，不能有空白";
        }
        if (!jdbcUrl.startsWith(URL_PREFIX)) {
            return "JDBC URL 必须以 " + URL_PREFIX + " 开头";
        }
        String rest = jdbcUrl.substring(URL_PREFIX.length());
        if (rest.indexOf('#') >= 0) {
            return "JDBC URL 不能包含 #";
        }
        int queryStart = rest.indexOf('?');
        String location = queryStart < 0 ? rest : rest.substring(0, queryStart);
        int pathStart = location.indexOf('/');
        if (!validHosts(pathStart < 0 ? location : location.substring(0, pathStart))) {
            return HOST_PROBLEM;
        }
        if (pathStart < 0 || !DATABASE.matcher(location.substring(pathStart + 1)).matches()) {
            return "JDBC URL 必须写明数据库名，数据库名只能包含字母、数字、下划线、$ 和 -";
        }
        return queryStart < 0 ? null : checkParameters(rest.substring(queryStart + 1));
    }

    /**
     * 取出已通过校验的 URL 里的参数名，保持原样大小写
     *
     * @param jdbcUrl 已通过 {@link #checkJdbcUrl(String)} 的 URL
     * @return 参数名集合
     */
    static Set<String> parameterNames(String jdbcUrl) {
        Set<String> names = new LinkedHashSet<>();
        int queryStart = jdbcUrl.indexOf('?');
        if (queryStart < 0) {
            return names;
        }
        for (String pair : jdbcUrl.substring(queryStart + 1).split("&", -1)) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                names.add(pair.substring(0, eq));
            }
        }
        return names;
    }

    private static boolean validHosts(String hosts) {
        if (hosts.isEmpty()) {
            return false;
        }
        for (String host : hosts.split(",", -1)) {
            Matcher matcher = HOST.matcher(host);
            if (!matcher.matches()) {
                return false;
            }
            String port = matcher.group(1);
            if (port != null && Integer.parseInt(port) > MAX_PORT) {
                return false;
            }
        }
        return true;
    }

    private static String checkParameters(String query) {
        Set<String> seen = new HashSet<>();
        for (String pair : query.split("&", -1)) {
            if (pair.isEmpty()) {
                // 连续或结尾的 & 不携带任何参数，Connector/J 同样跳过
                continue;
            }
            int eq = pair.indexOf('=');
            String name = eq < 0 ? pair : pair.substring(0, eq);
            if (name.indexOf('%') >= 0) {
                return "JDBC URL 的参数名不能使用 URL 编码（%）";
            }
            if (eq < 0 || !PARAMETER_NAME.matcher(name).matches()) {
                return "JDBC URL 的参数必须写成 名称=值，名称只能由字母和数字组成";
            }
            String key = name.toLowerCase(Locale.ROOT);
            if (!ALLOWED_LOWER_CASE.contains(key)) {
                return "JDBC URL 参数 " + name + " 不在允许列表中，允许的参数：" + String.join("、", ALLOWED_PARAMETERS);
            }
            if (!seen.add(key)) {
                return "JDBC URL 参数 " + name + " 重复出现";
            }
            if (BAD_PERCENT_ESCAPE.matcher(pair.substring(eq + 1)).find()) {
                return "JDBC URL 参数 " + name + " 的值含有不完整的 % 编码";
            }
        }
        return null;
    }

    private static boolean isVisibleAscii(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c <= ' ' || c > '~') {
                return false;
            }
        }
        return true;
    }

    private static Set<String> lowerCase(List<String> names) {
        Set<String> result = new HashSet<>();
        for (String name : names) {
            result.add(name.toLowerCase(Locale.ROOT));
        }
        return Set.copyOf(result);
    }
}
