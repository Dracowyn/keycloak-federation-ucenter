package cn.isekai.keycloak.federation.ucenter;

/**
 * UCenter 的 secmobicc/secmobile 与 phone-provider "+区号 号码" 属性格式之间的转换工具。
 * 均为纯函数，便于单元测试，也让 {@link UCenterFederationProvider} 保持聚焦。
 */
public final class PhoneNumberUtils {

    private PhoneNumberUtils() {
    }

    /**
     * 将 UCenter 的 secmobicc（区号）/secmobile（号码）规范化为 phone-provider 使用的
     * "+区号 号码" 格式（例如 "+86 13800138000"）；字段为空或非法时返回 null。
     *
     * @param secmobicc 区号，允许带或不带前导 +
     * @param secmobile 号码，允许含分隔符（会被清洗为纯数字）
     * @return 规范化后的手机号，或 null
     */
    public static String formatUCenterPhone(String secmobicc, String secmobile) {
        if (secmobicc == null || secmobicc.trim().isEmpty()
                || secmobile == null || secmobile.trim().isEmpty()) {
            return null;
        }
        // 清理区号：去除前导 + 符号，并校验为 1-4 位纯数字
        String cleanedCountryCode = secmobicc.trim();
        if (cleanedCountryCode.startsWith("+")) {
            cleanedCountryCode = cleanedCountryCode.substring(1);
        }
        if (!cleanedCountryCode.matches("^\\d{1,4}$")) {
            return null;
        }
        // 清理号码：只保留数字
        String cleanedMobile = secmobile.replaceAll("[^0-9]", "");
        if (cleanedMobile.isEmpty()) {
            return null;
        }
        return "+" + cleanedCountryCode + " " + cleanedMobile;
    }

    /**
     * 解析 phone-provider 的手机号属性值（格式 "+区号 号码"）。
     *
     * @param fullPhoneNumber 形如 "+86 13800138000" 的属性值
     * @return 长度为 2 的数组 [区号, 号码]；无法解析时返回 null
     */
    public static String[] parsePhoneAttribute(String fullPhoneNumber) {
        if (fullPhoneNumber == null) {
            return null;
        }
        String value = fullPhoneNumber.trim();
        if (value.startsWith("+")) {
            value = value.substring(1);
        }
        String[] chunk = value.split("\\s+");
        if (chunk.length != 2) {
            return null;
        }
        String areaCode = chunk[0];
        String number = chunk[1].replaceAll("[^0-9]", "");
        if (!areaCode.matches("^\\d{1,4}$") || number.isEmpty()) {
            return null;
        }
        return new String[]{areaCode, number};
    }
}
