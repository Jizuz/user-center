package com.user.portal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.user.service.SeedService;
import com.user.support.MySqlTestSupport;

/**
 * SSO 会话一致性与多实例兑换测试（task 3.3 / 3.4；design §4.6）。
 *
 * <p>「多实例」在此以**共享存储**表达：会话存 Redis、授权记录存 MySQL——
 * 任何实例都能读到同一份状态，故「实例 A 签发、实例 B 兑换」成立。
 */
@SpringBootTest
@AutoConfigureMockMvc
class SsoSessionConsistencyTest extends MySqlTestSupport {

    /** 客户端密钥明文（与种子里 bcrypt 哈希对应的原��）。 */
    private static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");

    private static final String AUTHORIZE_PATH = "/oauth/authorize";
    private static final String TOKEN_PATH = "/oauth/token";
    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private ObjectMapper objectMapper;

    /**
     * 清理数据。
     */
    @BeforeEach
    void clean() {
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
    }

    /**
     * 取会话 Cookie。
     *
     * @param response MockMvc 响应
     * @return 会话 Cookie；无则返回 {@code null}
     */
    private Cookie sessionCookie(org.springframework.test.web.servlet.MvcResult response) {
        Cookie[] cookies = response.getResponse().getCookies();
        return cookies == null || cookies.length == 0 ? null : cookies[0];
    }

    /**
     * 走完「授权 → 门户登录」，返回带授权码的回跳地址与会话 Cookie。
     *
     * @return 授权码与回跳地址、会话 Cookie
     * @throws Exception 请求异常
     */
    private String[] issueAuthorizationCode() throws Exception {
        var authorize = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();
        Cookie session = sessionCookie(authorize);

        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        var resumed = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(sessionCookie(login)))
                .andReturn();

        String location = resumed.getResponse().getHeader("Location");
        assertThat(location).isNotNull();
        String code = java.net.URLDecoder.decode(
                location.substring(location.indexOf("code=") + 5,
                        location.contains("&") ? location.indexOf("&") : location.length()),
                java.nio.charset.StandardCharsets.UTF_8);
        return new String[] {code, sessionCookie(login) == null ? null
                : sessionCookie(login).getValue()};
    }

    @Test
    @DisplayName("授权记录落在共享存储（MySQL），非实例内存")
    void authorizationIsPersistedInSharedStore() throws Exception {
        issueAuthorizationCode();

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM oauth2_authorization", Integer.class))
                .as("授权记录须落共享库——否则跨实例兑换必然失败")
                .isGreaterThan(0);
    }

    @Test
    @DisplayName("会话落在共享存储（Redis），非实例内存")
    void sessionIsPersistedInSharedStore() throws Exception {
        issueAuthorizationCode();

        Long sessionKeys = redisSessionKeyCount();
        assertThat(sessionKeys)
                .as("AS 登录会话须落 Redis（多实例一致的前提）")
                .isGreaterThan(0);
    }

    @Test
    @DisplayName("授权码可在另一实例兑换（授权在 A 签发、令牌在 B 兑换）")
    void authorizationCodeIsRedeemableAcrossInstances() throws Exception {
        String[] issued = issueAuthorizationCode();
        String code = issued[0];

        // 模拟「实例 B」：独立的一次请求，从共享存储取授权记录
        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("跨实例兑换须成功")
                .isEqualTo(200);
        var json = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(json.get("access_token").asText()).isNotBlank();
        assertThat(json.get("token_type").asText()).isEqualTo("Bearer");
    }

    @Test
    @DisplayName("授权码只能兑换一次（单次有效）")
    void authorizationCodeIsSingleUse() throws Exception {
        String[] issued = issueAuthorizationCode();
        String code = issued[0];

        mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        var second = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        assertThat(second.getResponse().getStatus())
                .as("授权码单次有效——二次兑换须失败")
                .isEqualTo(400);
    }

    /**
     * 统计 Redis 中的 AS 会话键数。
     *
     * @return 会话键数
     */
    private Long redisSessionKeyCount() {
        return countViaTemplate();
    }

    /**
     * 用 Spring 的 Redis 连接工厂计数会话键。
     *
     * @return 会话键数
     */
    private Long countViaTemplate() {
        var config = new org.springframework.data.redis.connection.RedisStandaloneConfiguration(
                System.getenv().getOrDefault("REDIS_HOST", "127.0.0.1"),
                Integer.parseInt(System.getenv().getOrDefault("REDIS_PORT", "6379")));
        String password = System.getenv("REDIS_PASSWORD");
        if (password != null && !password.isBlank()) {
            config.setPassword(password);
        }
        var factory = new org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory(config);
        factory.afterPropertiesSet();
        try (var connection = factory.getConnection()) {
            var keys = connection.keyCommands().keys(
                    "spring:session:sessions:*".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return (long) keys.size();
        } finally {
            factory.destroy();
        }
    }
}
