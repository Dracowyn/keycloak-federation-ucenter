package cn.isekai.keycloak.federation.ucenter;

import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * UCenter 的 secmobicc/secmobile 与 phone-provider "+区号 号码" 属性格式之间的转换工具。
 * 均为纯函数，便于单元测试，也让 {@link UCenterFederationProvider} 保持聚焦。
 * <p>
 * 两侧共用的规则：区号加号码不超过 15 位；区号为 86 时号码必须是 1 开头的 11 位。不合规的一律视为没有号码，
 * 不做去分隔符之类的猜测性修正。
 * <ul>
 *     <li>读 UCenter 一侧（{@link #formatUCenterPhone}）最严：区号必须是可选的一个 + 加 1～3 位、不以 0 开头的数字，
 *     号码必须是 5～15 位纯数字，都不去首尾空白。按号码查 UCenter 用的是精确匹配（{@code secmobicc IN (cc, +cc)}、
 *     {@code secmobile=?}），规整得比它宽的行（区号带前导 0、首尾有空白）可能查不到，「一号多人」判断和归属核对
 *     就会漏掉它，所以读 UCenter 一侧不接受这类行，一律视为没有号码。即使精确查询命中它们
 *     （如 PAD SPACE 排序规则下比较时忽略尾随空格），也只会让判断更保守：被算作同号的另一人，或查不到唯一持有人。</li>
 *     <li>解析 phone-provider 属性一侧（{@link #parsePhoneAttribute}）与 phone-provider 校验请求号码的规则一致：
 *     去首尾空白，区号允许一个前导 +，去掉前导 0 后为 1～3 位且不为 0；号码必须本来就是纯数字，至少 5 位。</li>
 * </ul>
 */
public final class PhoneNumberUtils {

    // E.164 规定区号加号码最多 15 位
    private static final int MAX_E164_DIGITS = 15;
    // 去掉前导 0 后区号的最大位数（E.164 国家码 1～3 位）
    private static final int MAX_AREA_CODE_DIGITS = 3;
    private static final int MIN_NUMBER_DIGITS = 5;
    private static final String CHINA_AREA_CODE = "86";
    private static final Pattern DIGITS = Pattern.compile("[0-9]+");
    private static final Pattern LEADING_ZEROS = Pattern.compile("^0+");
    private static final Pattern CHINA_MOBILE_NUMBER = Pattern.compile("1[0-9]{10}");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");
    // 读 UCenter 时的区号与号码：不去空白、不去前导 0，与按号码精确查询能命中的行一致
    private static final Pattern UCENTER_AREA_CODE = Pattern.compile("\\+?([1-9][0-9]{0,2})");
    private static final Pattern UCENTER_NUMBER = Pattern.compile("[0-9]{5,15}");

    private PhoneNumberUtils() {
    }

    /**
     * 将 UCenter 的 secmobicc（区号）/secmobile（号码）规范化为 phone-provider 使用的
     * "+区号 号码" 格式（例如 "+86 13800138000"）；字段为空或不合规时返回 null。
     *
     * @param secmobicc 区号，允许一个前导 +，不允许前导 0 与空白
     * @param secmobile 号码，必须是 5～15 位纯数字
     * @return 规范化后的手机号，或 null
     */
    public static String formatUCenterPhone(String secmobicc, String secmobile) {
        if (secmobicc == null || secmobile == null) {
            return null;
        }
        Matcher area = UCENTER_AREA_CODE.matcher(secmobicc);
        if (!area.matches() || !UCENTER_NUMBER.matcher(secmobile).matches()) {
            return null;
        }
        return checkCombined(area.group(1), secmobile).map(PhoneNumber::full).orElse(null);
    }

    /**
     * 解析后的 phone-provider 手机号。
     *
     * @param areaCode 区号（不带 + 和前导 0）
     * @param number   号码（纯数字）
     */
    public record PhoneNumber(String areaCode, String number) {
        /**
         * @return phone-provider 属性格式 "+区号 号码"
         */
        public String full() {
            return "+" + areaCode + " " + number;
        }
    }

    /**
     * 解析 phone-provider 的手机号属性值（格式 "+区号 号码"），按 phone-provider 的规则校验（比读 UCenter 一侧宽）。
     *
     * @param fullPhoneNumber 形如 "+86 13800138000" 的属性值
     * @return 区号与号码；无法解析或不合规时返回 {@link Optional#empty()}
     */
    public static Optional<PhoneNumber> parsePhoneAttribute(String fullPhoneNumber) {
        if (fullPhoneNumber == null) {
            return Optional.empty();
        }
        String[] chunk = WHITESPACE.split(fullPhoneNumber.strip());
        if (chunk.length != 2) {
            return Optional.empty();
        }
        return normalize(chunk[0], chunk[1]);
    }

    private static Optional<PhoneNumber> normalize(String areaCode, String phoneNumber) {
        String area = normalizeAreaCode(areaCode);
        String number = phoneNumber == null ? null : phoneNumber.strip();
        if (area == null || number == null || !DIGITS.matcher(number).matches()
                || number.length() < MIN_NUMBER_DIGITS) {
            return Optional.empty();
        }
        return checkCombined(area, number);
    }

    /**
     * 两侧共用的检查：区号加号码不超过 15 位，86 区号的号码必须是 1 开头的 11 位。
     *
     * @param area   不带 + 与前导 0 的区号
     * @param number 纯数字号码
     */
    private static Optional<PhoneNumber> checkCombined(String area, String number) {
        if (area.length() + number.length() > MAX_E164_DIGITS) {
            return Optional.empty();
        }
        if (CHINA_AREA_CODE.equals(area) && !CHINA_MOBILE_NUMBER.matcher(number).matches()) {
            return Optional.empty();
        }
        return Optional.of(new PhoneNumber(area, number));
    }

    private static String normalizeAreaCode(String areaCode) {
        if (areaCode == null) {
            return null;
        }
        String area = areaCode.strip();
        if (area.startsWith("+")) {
            area = area.substring(1);
        }
        if (!DIGITS.matcher(area).matches()) {
            return null;
        }
        area = LEADING_ZEROS.matcher(area).replaceFirst("");
        return area.isEmpty() || area.length() > MAX_AREA_CODE_DIGITS ? null : area;
    }
}
