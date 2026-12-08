package com.user.support;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * 测试库与联调库隔离（防测试污染联调数据）。
 *
 * <p>此前测试直接跑在联调库 {@code user} 上：Flyway 迁移 + 种子会重写
 * {@code sys_client.client_secret} 哈希、冲掉验收账号的角色绑定——
 * 表现为「昨天还能用的联调环境，今天令牌兑换报 invalid_client」。
 *
 * <p>约束：测试必须落在**独立 schema**（默认 {@code <联调库>_test}），
 * 联调库不被测试触碰。
 */
class TestSchemaIsolationTest extends MySqlTestSupport {

    @Test
    @DisplayName("测试 schema 与联调 schema 分离（默认 <联调库>_test）")
    void testSchemaDiffersFromDevSchema() {
        String devSchema = MySqlTestSupport.devSchema();
        String testSchema = MySqlTestSupport.testSchema();

        assertThat(testSchema).isNotEqualTo(devSchema);
        assertThat(testSchema).endsWith("_test");
    }

    @Test
    @DisplayName("应用连接串指向测试 schema")
    void jdbcUrlPointsToTestSchema() {
        assertThat(MySqlTestSupport.jdbcUrl())
                .contains("/" + MySqlTestSupport.testSchema() + "?");
    }

    @Test
    @DisplayName("跨库连接串按 schema 名生成（不再硬编码库名）")
    void jdbcUrlForSchemaRewritesDatabaseName() {
        assertThat(MySqlTestSupport.jdbcUrlForSchema("chatte"))
                .contains("/chatte?");
    }
}
