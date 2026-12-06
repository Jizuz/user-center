package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

/**
 * bcrypt 跨语言兼容测试（task 2.6 / 2.7；design D7）。
 *
 * <p>Python {@code bcrypt} 生成的 {@code $2b$} 哈希必须能被 Java
 * {@code BCryptPasswordEncoder} 校验——这是两语言栈间唯一的数据格式耦合点，
 * 必须以真实样本验证而非假设。
 *
 * <p>样本由 Python {@code bcrypt.hashpw(pwd, bcrypt.gensalt(rounds=12))} 生成。
 */
class BcryptCrossLanguageTest {

    /** Python bcrypt 生成：明文 {@code admin}，cost 12。 */
    private static final String PYTHON_BCRYPT_HASH_ADMIN =
            "$2b$12$DrHWPuNkIXByy3WylnqIs.lwqvMXXOP1iQjpxUFk1iKOsbcDqLTdy";

    /** Python bcrypt 生成：明文 {@code P@ssw0rd-2026}，cost 12。 */
    private static final String PYTHON_BCRYPT_HASH_COMPLEX =
            "$2b$12$gZPpS6An1ugJYkYJlOTR8.FqEs4ZiOpLH6/XGZl9TAaxVcoS1AEr.";

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    @Test
    @DisplayName("Python 生成的 $2b$ 哈希可被 Java 校验通过")
    void pythonGeneratedHashIsVerified() {
        assertThat(encoder.matches("admin", PYTHON_BCRYPT_HASH_ADMIN))
                .as("Python bcrypt 哈希须能被 Java 校验通过")
                .isTrue();
    }

    @Test
    @DisplayName("Python 生成的 $2b$ 哈希对错误口令返回不匹配")
    void wrongPasswordDoesNotMatchPythonHash() {
        assertThat(encoder.matches("wrong-password", PYTHON_BCRYPT_HASH_ADMIN)).isFalse();
    }

    @Test
    @DisplayName("含特殊字符的口令同样跨语言可校验")
    void complexPasswordIsVerified() {
        assertThat(encoder.matches("P@ssw0rd-2026", PYTHON_BCRYPT_HASH_COMPLEX)).isTrue();
    }

    @Test
    @DisplayName("Java 侧生成的哈希使用 Python 兼容前缀（$2a$ / $2b$）")
    void javaGeneratedHashUsesPythonCompatiblePrefix() {
        String javaHash = encoder.encode("admin");

        assertThat(javaHash)
                .as("Java 生成前缀须落在 Python bcrypt 接受的范围")
                .satisfiesAnyOf(
                        h -> assertThat(h).startsWith("$2a$"),
                        h -> assertThat(h).startsWith("$2b$"));
    }

    @Test
    @DisplayName("Python 哈希可被 Java 重新编码为等价校验结果")
    void pythonHashRoundTripsThroughJava() {
        // 用 Java 校验通过的哈希可直接用于 matches——即迁移后无需重算哈希
        assertThat(encoder.matches("admin", PYTHON_BCRYPT_HASH_ADMIN)).isTrue();
        assertThat(encoder.matches("admin", encoder.encode("admin"))).isTrue();
    }
}
