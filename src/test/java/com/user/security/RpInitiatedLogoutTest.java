package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.Cookie;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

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
 * RP-initiated 全局登出测试（task 5.7 / 5.8；design §4.5「Redis 键空间」与端点约定表）。
 *
 * <p>验证三件事：
 * <ul>
 *   <li>{@code GET /oauth/logout} 销毁 AS 会话（登出后其它入口须重新认证）；</li>
 *   <li>{@code post_logout_redirect_uri} 须落在客户端白名单内，白名单外一律拒绝跳转
 *       （开放重定向是 RP-initiated 登出最典型的漏洞面）；</li>
 *   <li>登出成功后按白名单回跳，并原样带回 {@code state}。</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureMockMvc
class RpInitiatedLogoutTest extends MySqlTestSupport {

    /** 客户端密钥明文（与种子里 bcrypt 哈希对应的原值）。 */
    private static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");

    private static final String AUTHORIZE_PATH = "/oauth/authorize";
    private static final String TOKEN_PATH = "/oauth/token";
    private static final String LOGOUT_PATH = "/oauth/logout";
    private static final String REDIRECT_URI = "http://localhost:5173/callback";
    private static final String POST_LOGOUT_URI = "http://localhost:5173/logout";
    private static final String EVIL_URI = "http://evil.example.com/steal";
    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final long TEST_UID = 9101L;
    private static final String TEST_MOBILE = "13800008888";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private ObjectMapper objectMapper;

    /**
     * 清理数据并造一个带登出白名单的客户端与测试用户。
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
                        + "enabled) VALUES ('chatte', 'Chatte 用户端', ?, ?, ?, 1, 30, 7, 1)",
                "[\"" + REDIRECT_URI + "\"]",
                "[\"" + POST_LOGOUT_URI + "\"]",
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode(CLIENT_SECRET));

        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled, must_change_pwd) "
                        + "VALUES (?, ?, '登出测试用户', ?, 0, 0)",
                TEST_UID, TEST_MOBILE,
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode("pass1234"));
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, SeedService.ROLE_USER);
        jdbcTemplate.update("INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?)",
                TEST_UID, roleId);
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
     * 登录并换取授权码。
     *
     * @return 授权码与登录后的会话 Cookie
     * @throws Exception 请求异常
     */
    private LoggedIn loginAndIssueCode() throws Exception {
        var authorize = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();
        Cookie session = sessionCookie(authorize);

        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", TEST_MOBILE)
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();
        Cookie active = sessionCookie(login) != null ? sessionCookie(login) : session;

        var resumed = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(active))
                .andReturn();
        String location = resumed.getResponse().getHeader("Location");
        assertThat(location).as("须回跳并带授权码").isNotNull();
        String code = java.net.URLDecoder.decode(
                location.substring(location.indexOf("code=") + 5,
                        location.contains("&") ? location.indexOf("&") : location.length()),
                StandardCharsets.UTF_8);
        return new LoggedIn(code, active);
    }

    /**
     * 用授权码兑换令牌（含 id_token——登出的 id_token_hint 必需）。
     *
     * @param code 授权码
     * @return 令牌响应 JSON
     * @throws Exception 请求异常
     */
    private JsonNode exchangeCode(String code) throws Exception {
        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();
        assertThat(result.getResponse().getStatus()).as("令牌兑换须成功").isEqualTo(200);
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }

    @Test
    @DisplayName("RP-initiated 登出：销毁会话并按白名单回跳 post_logout_redirect_uri")
    void logoutDestroysSessionAndRedirectsToWhitelistedUri() throws Exception {
        LoggedIn loggedIn = loginAndIssueCode();
        JsonNode tokens = exchangeCode(loggedIn.code());
        String idToken = tokens.get("id_token").asText();
        assertThat(idToken).as("scope 含 openid 时须有 id_token").isNotBlank();

        var logout = mockMvc.perform(get(LOGOUT_PATH)
                        .queryParam("id_token_hint", idToken)
                        .queryParam("post_logout_redirect_uri", POST_LOGOUT_URI)
                        .queryParam("state", "xyz")
                        .cookie(loggedIn.session()))
                .andReturn();

        assertThat(logout.getResponse().getStatus())
                .as("登出成功须重定向")
                .isEqualTo(302);
        String location = logout.getResponse().getHeader("Location");
        assertThat(location)
                .as("须回跳到白名单内的 post_logout_redirect_uri")
                .startsWith(POST_LOGOUT_URI);
        assertThat(location).as("state 须原样回传").contains("state=xyz");
    }

    @Test
    @DisplayName("登出后 AS 会话被销毁：其它入口须重新认证")
    void sessionIsDestroyedSoOtherEntriesRequireReAuthentication() throws Exception {
        LoggedIn loggedIn = loginAndIssueCode();
        JsonNode tokens = exchangeCode(loggedIn.code());

        var logout = mockMvc.perform(get(LOGOUT_PATH)
                        .queryParam("id_token_hint", tokens.get("id_token").asText())
                        .cookie(loggedIn.session()))
                .andReturn();
        assertThat(logout.getResponse().getStatus())
                .as("登出成功须重定向")
                .isEqualTo(302);

        var afterLogout = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(loggedIn.session()))
                .andReturn();

        assertThat(afterLogout.getResponse().getStatus()).isEqualTo(302);
        String location = afterLogout.getResponse().getHeader("Location");
        assertThat(location)
                .as("会话已销毁，须重新走登录门户")
                .contains("/portal/login");
        assertThat(location).as("未重新认证不得再发授权码").doesNotContain("code=");
    }

    @Test
    @DisplayName("post_logout_redirect_uri 不在白名单内：完成登出但拒绝跳转（防开放重定向）")
    void postLogoutRedirectUriOutsideWhitelistIsRejected() throws Exception {
        LoggedIn loggedIn = loginAndIssueCode();
        JsonNode tokens = exchangeCode(loggedIn.code());

        var logout = mockMvc.perform(get(LOGOUT_PATH)
                        .queryParam("id_token_hint", tokens.get("id_token").asText())
                        .queryParam("post_logout_redirect_uri", EVIL_URI)
                        .cookie(loggedIn.session()))
                .andReturn();

        assertThat(logout.getResponse().getStatus())
                .as("白名单外的回跳地址须被拒绝")
                .isEqualTo(400);
        assertThat(logout.getResponse().getErrorMessage())
                .as("须以 invalid_request 拒绝，并指明是回跳地址参数")
                .contains("invalid_request")
                .contains("post_logout_redirect_uri");
        String location = logout.getResponse().getHeader("Location");
        assertThat(location == null ? "" : location)
                .as("不得跳转到未登记地址")
                .doesNotContain("evil.example.com");

        // spec「登出跳转地址不在白名单被拒绝跳转」：系统完成登出但拒绝跳转——
        // 拒绝跳转不等于放弃登出，服务端会话仍须销毁
        var afterLogout = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(loggedIn.session()))
                .andReturn();

        assertThat(afterLogout.getResponse().getHeader("Location"))
                .as("拒绝跳转不等于放弃登出——会话须已销毁")
                .contains("/portal/login");
    }

    /**
     * 登录结果（授权码 + 会话 Cookie）。
     *
     * @param code 授权码
     * @param session 会话 Cookie
     */
    private record LoggedIn(String code, Cookie session) {
    }
}
