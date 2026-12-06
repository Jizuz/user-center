package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import com.user.service.SeedService;
import com.user.support.MySqlTestSupport;

/**
 * 测试专用 grant 契约（task 10.1 / 10.2；design D9）。
 *
 * <p>签发域剥离后，e2e / 脚本仍需构造「合法用户令牌」来验证复核链路——
 * 本通道<b>仅在 {@code test} profile 开启</b>，生产 profile 硬禁用。
 */
@SpringBootTest
@ActiveProfiles("test")
@AutoConfigureMockMvc
class TestTokenGrantTest extends MySqlTestSupport {

    private static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");
    private static final String TOKEN_PATH = "/oauth/token";
    private static final String GRANT_TYPE =
            "urn:user-center:params:oauth:grant-type:test-token";
    private static final String MOBILE = "13800006666";
    private static final long TEST_UID = 9601L;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private ObjectMapper objectMapper;

    /**
     * 准备客户端与用户。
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
                        + "VALUES (?, ?, '测试取令用户', ?, 0, 0)",
                TEST_UID, MOBILE,
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode("pass1234"));
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, SeedService.ROLE_USER);
        jdbcTemplate.update("INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?)",
                TEST_UID, roleId);
    }

    @Test
    @DisplayName("test profile：测试专用 grant 可为既有用户取到合法令牌")
    void testGrantIssuesUsableToken() throws Exception {
        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", GRANT_TYPE)
                        .param("mobile", MOBILE)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("测试专用 grant 须签发成功：%s", result.getResponse().getContentAsString())
                .isEqualTo(200);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("access_token").asText()).isNotBlank();

        SignedJWT jwt = SignedJWT.parse(body.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());
        assertThat(claims.get("sub").asText())
                .as("令牌主体须为被测用户")
                .isEqualTo(String.valueOf(TEST_UID));
        assertThat(claims.get("uid").asText()).isEqualTo(String.valueOf(TEST_UID));
        assertThat(claims.get("scopes").isArray())
                .as("scopes 一律取自用户 RBAC")
                .isTrue();
    }

    @Test
    @DisplayName("test profile：用户不存在时拒绝签发")
    void testGrantRejectsUnknownUser() throws Exception {
        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", GRANT_TYPE)
                        .param("mobile", "13800000000")
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
    }
}
