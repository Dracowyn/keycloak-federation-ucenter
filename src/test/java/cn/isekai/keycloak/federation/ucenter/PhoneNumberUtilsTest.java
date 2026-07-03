package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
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
        @DisplayName("区号与号码含首尾空白时 trim 后处理")
        void trimsWhitespace() {
            assertEquals("+1 5551234567",
                    PhoneNumberUtils.formatUCenterPhone(" 1 ", " 5551234567 "));
        }

        @Test
        @DisplayName("号码含分隔符时清洗为纯数字")
        void cleansSeparators() {
            assertEquals("+86 13800138000",
                    PhoneNumberUtils.formatUCenterPhone("86", "138-0013-8000"));
            assertEquals("+86 13800138000",
                    PhoneNumberUtils.formatUCenterPhone("86", "138 0013 8000"));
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
        @DisplayName("区号非 1-4 位纯数字返回 null")
        void invalidCountryCode(String cc) {
            assertNull(PhoneNumberUtils.formatUCenterPhone(cc, "13800138000"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"----", "abc", "()- "})
        @DisplayName("号码清洗后无数字返回 null")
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
            assertArrayEquals(new String[]{"86", "13800138000"},
                    PhoneNumberUtils.parsePhoneAttribute("+86 13800138000"));
        }

        @Test
        @DisplayName("无加号前缀也能解析")
        void withoutPlus() {
            assertArrayEquals(new String[]{"86", "13800138000"},
                    PhoneNumberUtils.parsePhoneAttribute("86 13800138000"));
        }

        @Test
        @DisplayName("多个空格容错拆分")
        void multipleSpaces() {
            assertArrayEquals(new String[]{"86", "13800138000"},
                    PhoneNumberUtils.parsePhoneAttribute("+86   13800138000"));
        }

        @Test
        @DisplayName("首尾空白 trim 后解析")
        void trimsWhitespace() {
            assertArrayEquals(new String[]{"1", "5551234567"},
                    PhoneNumberUtils.parsePhoneAttribute("  +1 5551234567  "));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {
                "13800138000",         // 缺区号（单段）
                "+8613800138000",      // 无空格分隔（单段）
                "+86 138 000",         // 三段
                "+abc 13800138000",    // 区号非数字
                "+12345 13800138000",  // 区号超 4 位
                "+86 ----"             // 号码无数字
        })
        @DisplayName("非法输入返回 null")
        void invalidInputs(String input) {
            assertNull(PhoneNumberUtils.parsePhoneAttribute(input));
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
            assertArrayEquals(new String[]{"86", "13800138000"},
                    PhoneNumberUtils.parsePhoneAttribute(formatted));
        }

        @Test
        @DisplayName("含分隔符的号码经格式化清洗后可被解析回")
        void roundTripWithSeparators() {
            String formatted = PhoneNumberUtils.formatUCenterPhone("+86", "138-0013-8000");
            assertArrayEquals(new String[]{"86", "13800138000"},
                    PhoneNumberUtils.parsePhoneAttribute(formatted));
        }
    }
}
