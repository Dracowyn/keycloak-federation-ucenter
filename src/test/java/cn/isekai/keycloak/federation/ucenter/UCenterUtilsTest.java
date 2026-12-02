package cn.isekai.keycloak.federation.ucenter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("UCenterUtils 密码哈希与验证")
class UCenterUtilsTest {

    @Nested
    @DisplayName("validatePassword(MD5)：hash = md5(md5(password)+salt)")
    class Md5Validate {

        @Test
        @DisplayName("makeHash 生成的哈希可被验证通过")
        void roundTrip() {
            String salt = "a1b2c3";
            String hash = UCenterUtils.makeHash("password123", salt);
            assertTrue(UCenterUtils.validatePassword("password123", hash, salt));
        }

        @Test
        @DisplayName("已知向量验证通过（公式 md5(md5(password)+salt)）")
        void knownVector() {
            // 来源：password="password123", salt="a1b2c3"
            // md5("password123")               = 482c811da5d5b4bc6d497ffa98491e38
            // md5(md5("password123")+"a1b2c3") = 78d34f22850e1dc2ebbe5175d7064542
            assertTrue(UCenterUtils.validatePassword(
                    "password123", "78d34f22850e1dc2ebbe5175d7064542", "a1b2c3"));
        }

        @Test
        @DisplayName("错误密码验证失败")
        void wrongPassword() {
            String salt = "a1b2c3";
            String hash = UCenterUtils.makeHash("password123", salt);
            assertFalse(UCenterUtils.validatePassword("wrong-password", hash, salt));
        }

        @Test
        @DisplayName("hash 为 null 返回 false 且不抛异常")
        void nullHash() {
            assertFalse(UCenterUtils.validatePassword("password123", null, "a1b2c3"));
        }

        @Test
        @DisplayName("password 为 null 返回 false 且不抛异常")
        void nullPassword() {
            assertFalse(UCenterUtils.validatePassword(null, "78d34f22850e1dc2ebbe5175d7064542", "a1b2c3"));
        }
    }

    @Nested
    @DisplayName("validatePassword(bcrypt)：hash 以 $2 开头")
    class BcryptValidate {

        @Test
        @DisplayName("bcrypt 产物可被验证通过")
        void roundTrip() {
            String hash = UCenterUtils.bcrypt("secret-pass");
            assertTrue(UCenterUtils.validatePassword("secret-pass", hash));
        }

        @Test
        @DisplayName("错误密码验证失败")
        void wrongPassword() {
            String hash = UCenterUtils.bcrypt("secret-pass");
            assertFalse(UCenterUtils.validatePassword("wrong-pass", hash));
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {
                "482c811da5d5b4bc6d497ffa98491e38", // 32 位 md5 十六进制串（salt 为空时的历史脏数据）
                "",                                  // 空串
                "not-a-hash"                         // 明显非法格式
        })
        @DisplayName("畸形/空/null 的 bcrypt 哈希一律 false 且不抛异常")
        void malformedHash(String hash) {
            assertDoesNotThrow(() ->
                    assertFalse(UCenterUtils.validatePassword("secret-pass", hash)));
        }
    }

    @Nested
    @DisplayName("bin2hex：与既有 MD5 十六进制输出等价")
    class Bin2Hex {

        @Test
        @DisplayName("16 字节摘要输出 32 位小写、保留前导 0")
        void matchesMd5HexFormat() {
            byte[] digest = {0x00, 0x00, 0x00, 0x01, 0x0f, (byte) 0xa0, (byte) 0xff, 0x10,
                    0, 0, 0, 0, 0, 0, 0, 0};
            assertEquals("000000010fa0ff100000000000000000", UCenterUtils.bin2hex(digest));
        }
    }

    @Nested
    @DisplayName("makeSalt：6 位十六进制随机盐")
    class MakeSalt {

        @Test
        @DisplayName("长度为 6 且匹配 [0-9a-f]{6}")
        void formatAndLength() {
            for (int i = 0; i < 100; i++) {
                String salt = UCenterUtils.makeSalt();
                assertEquals(6, salt.length());
                assertTrue(salt.matches("[0-9a-f]{6}"),
                        "盐值应为 6 位十六进制字符，实际为: " + salt);
            }
        }
    }
}
