package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

import com.user.service.SeedService;
import com.user.support.MySqlTestSupport;

/**
 * 测试专用 grant 的生产硬禁用（task 10.2）。
 *
 * <p>非 {@code test} profile 下：客户端未登记该授权类型，转换器与认证提供者均不存在——
 * 请求一律被协议层拒绝（{@code unsupported_grant_type}）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class TestTokenGrantDisabledTest extends MySqlTestSupport {

    private static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");
    private static final String GRANT_TYPE =
            "urn:user-center:params:oauth:grant-type:test-token";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    /**
     * 准备客户端与用户（与启用场景一致，便于对照）。
     */
    @BeforeEach
    void prepare() {
        seedService.seed();
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_user WHERE mobile <> 'admin'");
        jdbcTemplate.update("DELETE FROM sys_client");
        jdbcTemplate.update("DELETE FROM oauth2_authorization");
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "client_secret, require_pkce, access_token_ttl_min, refresh_token_ttl_days, "
                        + "enabled) VALUES ('chatte', 'Chatte 用户端', "
                        + "'[\"http://localhost:5173/callback\"]', '[]', ?, 1, 30, 7, 1)",
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode(CLIENT_SECRET));
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled, must_change_pwd) "
                        + "VALUES (9602, '13800006777', '生产档用户', ?, 0, 0)",
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode("pass1234"));
    }

    @Test
    @DisplayName("生产 profile：测试专用 grant 被协议层拒绝")
    void testGrantIsDisabledOutsideTestProfile() throws Exception {
        var result = mockMvc.perform(post("/oauth/token")
                        .param("grant_type", GRANT_TYPE)
                        .param("mobile", "13800006777")
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("生产 profile 不得暴露测试取令通道")
                .isEqualTo(400);
        assertThat(result.getResponse().getContentAsString())
                .as("须以协议层错误拒绝")
                .contains("unsupported_grant_type");
    }
}
