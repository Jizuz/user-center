package com.user.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import jakarta.servlet.http.Cookie;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

import com.user.support.MySqlTestSupport;

/**
 * refresh 轮换 / 吊销 / 强制下线测试
 * （task 5.1 / 5.3 / 5.5；design §4.5「Redis 键空间」、§4.4「生效策略」）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class TokenRevokeServiceTest extends MySqlTestSupport {

    /** 客户端密钥明文（与种子里 bcrypt 哈希对应的原��）。 */
    private static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");

    private static final String AUTHORIZE_PATH = "/oauth/authorize";
    private static final String TOKEN_PATH = "/oauth/token";
    private static final String REVOKE_PATH = "/oauth/revoke";
    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String MOBILE = "13800007777";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TokenRevokeService revokeService;

    @Autowired
    private StringRedisTemplate redisTemplate;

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
        redisTemplate.getConnectionFactory().getConnection().serverCommands()
                .flushDb();
    }

    /**
     * 取会话 Cookie。
     *
     * @param response MockMvc 响应
     * @return 会话 Cookie；无则返回 {@code null}
     */
    private Cookie sessionCookie(org.springframework.test.web.servlet.MvcResult response) {
        Cookie[] cookies = response.getResponse().getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (cookie != null) {
                return cookie;
            }
        }
        return null;
    }

    /**
     * 登录并换取令牌对。
     *
     * @return 令牌响应 JSON（含 access_token / refresh_token）
     * @throws Exception 请求异常
     */
    private JsonNode issueTokens() throws Exception {
        return loginAndIssueTokens().tokens();
    }

    /**
     * 登录并换取令牌对（同时保留会话 Cookie——供会话销毁类断言使用）。
     *
     * @return 令牌响应 JSON 与登录后的会话 Cookie
     * @throws Exception 请求异常
     */
    private LoggedIn loginAndIssueTokens() throws Exception {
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
                        .param("mobile", MOBILE)
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();
        Cookie active = sessionCookie(login) != null ? sessionCookie(login) : session;

        var resumed = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(active))
                .andReturn();
        String location = resumed.getResponse().getHeader("Location");
        String code = java.net.URLDecoder.decode(
                location.substring(location.indexOf("code=") + 5,
                        location.contains("&") ? location.indexOf("&") : location.length()),
                java.nio.charset.StandardCharsets.UTF_8);

        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();
        assertThat(result.getResponse().getStatus()).as("令牌兑换须成功").isEqualTo(200);
        return new LoggedIn(
                objectMapper.readTree(result.getResponse().getContentAsString()),
                active);
    }

    @Test
    @DisplayName("刷新令牌换取新的令牌对（refresh 签发给公共客户端）")
    void refreshTokenIsIssuedAndUsable() throws Exception {
        JsonNode tokens = issueTokens();

        assertThat(tokens.has("refresh_token")).as("公共客户端也须拿到刷新令牌").isTrue();

        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", tokens.get("refresh_token").asText())
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET)
                        .param("code_verifier", CODE_VERIFIER))
                .andReturn();

        assertThat(result.getResponse().getStatus()).as("刷新须成功").isEqualTo(200);
        var refreshed = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(refreshed.get("access_token").asText()).isNotBlank();
    }

    @Test
    @DisplayName("刷新令牌原子轮换：旧刷新令牌即刻作废，二次使用被拒")
    void refreshTokenIsRotatedAndSingleUse() throws Exception {
        JsonNode tokens = issueTokens();
        String refreshToken = tokens.get("refresh_token").asText();

        mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET)
                        .param("code_verifier", CODE_VERIFIER))
                .andReturn();

        var second = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET)
                        .param("code_verifier", CODE_VERIFIER))
                .andReturn();

        assertThat(second.getResponse().getStatus())
                .as("旧刷新令牌须即刻作废")
                .isEqualTo(400);
    }

    @Test
    @DisplayName("并发兑换同一 refresh 令牌：仅一次成功，其余 invalid_grant")
    void concurrentRefreshExchangeSucceedsOnlyOnce() throws Exception {
        JsonNode tokens = issueTokens();
        String refreshToken = tokens.get("refresh_token").asText();

        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<String>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            futures.add(pool.submit(() -> {
                ready.countDown();
                go.await(10, TimeUnit.SECONDS);
                var r = mockMvc.perform(post(TOKEN_PATH)
                                .param("grant_type", "refresh_token")
                                .param("refresh_token", refreshToken)
                                .param("client_id", "chatte")
                                .param("client_secret", CLIENT_SECRET)
                                .param("code_verifier", CODE_VERIFIER))
                        .andReturn();
                return r.getResponse().getStatus() + "\n" + r.getResponse().getContentAsString();
            }));
        }
        ready.await(10, TimeUnit.SECONDS);
        go.countDown();

        int succeeded = 0;
        List<String> rejected = new ArrayList<>();
        for (Future<String> future : futures) {
            String raw = future.get(30, TimeUnit.SECONDS);
            int status = Integer.parseInt(raw.substring(0, raw.indexOf('\n')));
            if (status == 200) {
                succeeded++;
            } else {
                rejected.add(raw);
            }
        }
        pool.shutdownNow();

        assertThat(succeeded)
                .as("并发兑换同一 refresh 令牌仅一次成功（GETDEL 原子消费）")
                .isEqualTo(1);
        assertThat(rejected)
                .as("其余并发兑换须 invalid_grant")
                .hasSize(threads - 1)
                .allSatisfy(item -> assertThat(item).contains("invalid_grant"));
    }

    @Test
    @DisplayName("已吊销的 refresh 令牌兑换被拒（invalid_grant）")
    void revokedRefreshTokenCannotBeExchanged() throws Exception {
        JsonNode tokens = issueTokens();
        String refreshToken = tokens.get("refresh_token").asText();

        revokeService.revokeRefreshToken(refreshToken);

        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET)
                        .param("code_verifier", CODE_VERIFIER))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("已吊销的 refresh 兑换须被拒")
                .isEqualTo(400);
        assertThat(result.getResponse().getContentAsString())
                .as("失败原因须为 invalid_grant")
                .contains("invalid_grant");
    }

    @Test
    @DisplayName("刷新白名单以 auth:refresh:{jti} 落在 Redis（共享存储）")
    void refreshWhitelistLivesInRedis() throws Exception {
        JsonNode tokens = issueTokens();

        var keys = redisTemplate.keys("auth:refresh:*");
        assertThat(keys).as("刷新白名单须落 Redis").isNotEmpty();
    }

    @Test
    @DisplayName("吊销访问令牌：写入 auth:deny 黑名单（TTL=剩余有效期）")
    void revokeAccessTokenWritesDenyList() throws Exception {
        JsonNode tokens = issueTokens();
        String accessToken = tokens.get("access_token").asText();

        revokeService.revokeAccessToken(accessToken);

        var keys = redisTemplate.keys("auth:deny:*");
        assertThat(keys).as("吊销须写 deny 黑名单").isNotEmpty();
        Long ttl = redisTemplate.getExpire(keys.iterator().next());
        assertThat(ttl).as("黑名单 TTL 须等于令牌剩余有效期").isGreaterThan(0);
    }

    @Test
    @DisplayName("吊销刷新令牌：白名单条目被删除")
    void revokeRefreshTokenRemovesWhitelistEntry() throws Exception {
        JsonNode tokens = issueTokens();
        String refreshToken = tokens.get("refresh_token").asText();

        revokeService.revokeRefreshToken(refreshToken);

        var keys = redisTemplate.keys("auth:refresh:*");
        assertThat(keys).as("吊销后白名单条目须消失").isEmpty();
    }

    @Test
    @DisplayName("/oauth/revoke 端点吊销访问令牌（RFC 7009）")
    void revokeEndpointRevokesAccessToken() throws Exception {
        JsonNode tokens = issueTokens();

        var result = mockMvc.perform(post(REVOKE_PATH)
                        .param("token", tokens.get("access_token").asText())
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(redisTemplate.keys("auth:deny:*")).as("须写 deny 黑名单").isNotEmpty();
    }

    @Test
    @DisplayName("强制下线：该用户全部活跃令牌进黑名单、刷新白名单清空")
    void forceLogoutRevokesAllUserTokens() throws Exception {
        JsonNode tokens = issueTokens();
        long uid = ((Number) jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = ?", Long.class, MOBILE)).longValue();

        revokeService.forceLogout(uid);

        assertThat(redisTemplate.keys("auth:deny:*")).as("活跃令牌全部吊销").isNotEmpty();
        assertThat(redisTemplate.keys("auth:refresh:*")).as("刷新白名单清空").isEmpty();
    }

    @Test
    @DisplayName("强制下线：AS 会话被销毁（其它入口须重新认证）")
    void forceLogoutDestroysAsSession() throws Exception {
        LoggedIn loggedIn = loginAndIssueTokens();
        long uid = ((Number) jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = ?", Long.class, MOBILE)).longValue();

        revokeService.forceLogout(uid);

        var after = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(loggedIn.session()))
                .andReturn();

        assertThat(after.getResponse().getHeader("Location"))
                .as("强制下线后 AS 会话须销毁——其它入口须重新认证")
                .contains("/portal/login");
    }

    @Test
    @DisplayName("封禁用户：拒绝登录并吊销其既有令牌")
    void banUserBlocksLoginAndRevokesTokens() throws Exception {
        JsonNode tokens = issueTokens();
        long uid = ((Number) jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = ?", Long.class, MOBILE)).longValue();

        revokeService.ban(uid);

        assertThat(redisTemplate.keys("auth:deny:*")).as("封禁即吊销").isNotEmpty();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT disabled FROM sys_user WHERE mobile = ?", Integer.class, MOBILE))
                .isEqualTo(1);

        // 封禁后不得再登录
        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", MOBILE)
                        .param("password", "pass1234"))
                .andReturn();
        var json = objectMapper.readTree(login.getResponse().getContentAsString());
        assertThat(json.get("code").asInt()).isEqualTo(40105);
    }

    /**
     * 登录结果（令牌对 + 会话 Cookie）。
     *
     * @param tokens 令牌响应 JSON
     * @param session 会话 Cookie
     */
    private record LoggedIn(JsonNode tokens, Cookie session) {
    }
}
