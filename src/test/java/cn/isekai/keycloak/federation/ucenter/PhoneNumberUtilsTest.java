package cn.isekai.keycloak.federation.ucenter;

import cn.isekai.keycloak.federation.ucenter.PhoneNumberUtils.PhoneNumber;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

@DisplayName("PhoneNumberUtils 手机号格式转换")
class PhoneNumberUtilsTest {

    @Nested
    @DisplayName("formatUCenterPhone：secmobicc/secmobile -> \"+区号 号码\"")
    class FormatUCenterPhone {

        @Test
        @DisplayName("正常区号与号码拼成带空格格式")
        void normal() {
            assertEquals("+86 13800138000",
                    PhoneNumberUtils.formatUCenterPhone("86", "13800138000"));
        }

        @Test
        @DisplayName("区号带前导加号时去除后拼接")
        void countryCodeWithPlus() {
            assertEquals("+86 13800138000",
                    PhoneNumberUtils.formatUCenterPhone("+86", "13800138000"));
        }

        @Test
        @DisplayName("区号与号码含首尾空白时视为没有号码：读 UCenter 一侧不接受这类行，即使精确查询命中它们也只会让判断更保守")
        void rejectsWhitespace() {
            assertNull(PhoneNumberUtils.formatUCenterPhone(" 1 ", " 5551234567 "));
        }

        @Test
        @DisplayName("号码含分隔符时视为不规范，不做猜测性清洗")
        void rejectsSeparators() {
            assertNull(PhoneNumberUtils.formatUCenterPhone("86", "138-0013-8000"));
            assertNull(PhoneNumberUtils.formatUCenterPhone("86", "138 0013 8000"));
        }

        @ParameterizedTest
        @CsvSource(value = {
                "86,1380013800,NULL",                // 86 区号码不足 11 位
                "86,23800138000,NULL",               // 86 区号码不以 1 开头
                "86,138001380001,NULL",              // 86 区号码超过 11 位
                "1,2025,NULL",                       // 号码不足 5 位
                "1,2025550101234567,NULL",           // 号码超过 15 位
                "44,77009001234567,NULL",            // 区号加号码超过 15 位
                "0,2025550101,NULL",                 // 区号去掉前导 0 后为空
                "1234,2025550101,NULL",              // 区号超过 3 位
                "+-1,2025550101,NULL"                // 区号含非数字
        }, nullValues = "NULL")
        @DisplayName("与 phone-provider 相同的规整规则：不规范的区号或号码视为没有号码，解析属性时同样拒绝")
        void normalizesLikePhoneProvider(String cc, String mobile, String expected) {
            assertEquals(expected, PhoneNumberUtils.formatUCenterPhone(cc, mobile));
            assertEquals(expected == null, PhoneNumberUtils.parsePhoneAttribute("+" + cc + " " + mobile).isEmpty());
        }

        @ParameterizedTest
        @CsvSource(value = {
                "0086|13800138000",
                "086|13800138000",
                "+086|13800138000",
                "01|2025550123",
                "+01|2025550123",
                " 86|13800138000",
                "86 |13800138000",
                "86| 13800138000",
                "86|13800138000 ",
                "+ 86|13800138000"
        }, delimiter = '|', ignoreLeadingAndTrailingWhitespace = false)
        @DisplayName("比规范写法宽的行（区号前导 0、首尾空白）一律视为没有号码，不论精确查询能否命中它们")
        void rejectsWhatTheExactQueryCannotMatch(String cc, String mobile) {
            assertNull(PhoneNumberUtils.formatUCenterPhone(cc, mobile));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   "})
        @DisplayName("区号为空/空白返回 null")
        void blankCountryCode(String cc) {
            assertNull(PhoneNumberUtils.formatUCenterPhone(cc, "13800138000"));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   "})
        @DisplayName("号码为空/空白返回 null")
        void blankMobile(String mobile) {
            assertNull(PhoneNumberUtils.formatUCenterPhone("86", mobile));
        }

        @ParameterizedTest
        @ValueSource(strings = {"abc", "8a", "12345", "8 6", "+"})
        @DisplayName("区号非 1～3 位纯数字返回 null")
        void invalidCountryCode(String cc) {
            assertNull(PhoneNumberUtils.formatUCenterPhone(cc, "13800138000"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"----", "abc", "()- "})
        @DisplayName("号码含非数字字符返回 null")
        void mobileWithoutDigits(String mobile) {
            assertNull(PhoneNumberUtils.formatUCenterPhone("86", mobile));
        }
    }

    @Nested
    @DisplayName("parsePhoneAttribute：\"+区号 号码\" -> [区号, 号码]")
    class ParsePhoneAttribute {

        @Test
        @DisplayName("标准格式拆成区号与号码")
        void standard() {
            assertEquals(Optional.of(new PhoneNumber("86", "13800138000")),
                    PhoneNumberUtils.parsePhoneAttribute("+86 13800138000"));
        }

        @Test
        @DisplayName("无加号前缀也能解析")
        void withoutPlus() {
            assertEquals(Optional.of(new PhoneNumber("86", "13800138000")),
                    PhoneNumberUtils.parsePhoneAttribute("86 13800138000"));
        }

        @Test
        @DisplayName("多个空格容错拆分")
        void multipleSpaces() {
            assertEquals(Optional.of(new PhoneNumber("86", "13800138000")),
                    PhoneNumberUtils.parsePhoneAttribute("+86   13800138000"));
        }

        @Test
        @DisplayName("首尾空白 trim 后解析")
        void trimsWhitespace() {
            assertEquals(Optional.of(new PhoneNumber("1", "5551234567")),
                    PhoneNumberUtils.parsePhoneAttribute("  +1 5551234567  "));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {
                "13800138000",         // 缺区号（单段）
                "+8613800138000",      // 无空格分隔（单段）
                "+86 138 000",         // 三段
                "+abc 13800138000",    // 区号非数字
                "+12345 13800138000",  // 区号超 3 位
                "+86 ----"             // 号码无数字
        })
        @DisplayName("非法输入返回空 Optional")
        void invalidInputs(String input) {
            assertEquals(Optional.empty(), PhoneNumberUtils.parsePhoneAttribute(input));
        }
    }

    @Nested
    @DisplayName("往返：format 后再 parse 保持一致")
    class RoundTrip {

        @Test
        @DisplayName("格式化后再解析区号与号码一致")
        void roundTrip() {
            String formatted = PhoneNumberUtils.formatUCenterPhone("86", "13800138000");
            assertEquals("+86 13800138000", formatted);
            assertEquals(Optional.of(new PhoneNumber("86", "13800138000")),
                    PhoneNumberUtils.parsePhoneAttribute(formatted));
        }

        @Test
        @DisplayName("区号带 + 与前导 0：读 UCenter 时视为没有号码，解析 phone-provider 属性时仍按其规则规整")
        void prefixedAreaCodeIsOnlyNormalizedOnTheAttributeSide() {
            assertNull(PhoneNumberUtils.formatUCenterPhone("+086", "13800138000"));
            assertEquals(Optional.of(new PhoneNumber("86", "13800138000")),
                    PhoneNumberUtils.parsePhoneAttribute("+086 13800138000"));
        }
    }
}
