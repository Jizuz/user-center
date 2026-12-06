package com.user.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.Cookie;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

import com.user.service.SeedService;
import com.user.support.MySqlTestSupport;

/**
 * 管理面测试基座——造用户 / 客户端，并提供「登录取访问令牌」的公共流程。
 *
 * <p>管理面以 Bearer 访问令牌认证，故测试须先走完整授权码流程拿到令牌。
 */
abstract class AdminTestSupport extends MySqlTestSupport {

    protected static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");

    protected static final String AUTHORIZE_PATH = "/oauth/authorize";
    protected static final String TOKEN_PATH = "/oauth/token";
    protected static final String REDIRECT_URI = "http://localhost:5173/callback";
    protected static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    protected static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /** 具备管理 scope 的用户 id。 */
    protected static final long ADMIN_UID = 9201L;
    /** 具备管理 scope 的用户登录账号。 */
    protected static final String ADMIN_MOBILE = "13800007770";
    /** 仅普通用户 scope 的用户 id。 */
    protected static final long PLAIN_UID = 9202L;
    /** 仅普通用户 scope 的用户登录账号。 */
    protected static final String PLAIN_MOBILE = "13800007771";

    @Autowired
    protected MockMvc mockMvc;

    @Autowired
    protected JdbcTemplate jdbcTemplate;

    @Autowired
    protected SeedService seedService;

    @Autowired
    protected ObjectMapper objectMapper;

    /**
     * 清理数据并造两个用户（管理员 / 普通用户）与客户端。
     */
    @BeforeEach
    void prepareAdminFixture() {
        seedService.seed();
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_user WHERE mobile <> 'admin'");
        jdbcTemplate.update("DELETE FROM sys_client");
        jdbcTemplate.update("DELETE FROM oauth2_authorization");
        jdbcTemplate.update("DELETE FROM sys_audit_log");
        // 高危用例临时建的 scope 模板不属基线——逐用例清理，避免用例间互相污染
        jdbcTemplate.update("DELETE FROM sys_role_scope WHERE scope_id IN "
                + "(SELECT id FROM sys_scope WHERE template LIKE 'risk:%')");
        jdbcTemplate.update("DELETE FROM sys_scope WHERE template LIKE 'risk:%'");
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "client_secret, require_pkce, access_token_ttl_min, refresh_token_ttl_days, "
                        + "enabled) VALUES ('chatte', 'Chatte 用户端', ?, '[]', ?, 1, 30, 7, 1)",
                "[\"" + REDIRECT_URI + "\"]",
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode(CLIENT_SECRET));

        Long adminRoleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, SeedService.ROLE_ADMIN);
        Long userRoleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, SeedService.ROLE_USER);

        createUser(ADMIN_UID, ADMIN_MOBILE, adminRoleId);
        createUser(PLAIN_UID, PLAIN_MOBILE, userRoleId);
    }

    /**
     * 造一个用户并绑定角色。
     *
     * @param uid 用户 id
     * @param mobile 登录账号
     * @param roleId 角色 id
     */
    protected void createUser(long uid, String mobile, Long roleId) {
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled, must_change_pwd) "
                        + "VALUES (?, ?, '管理测试用户', ?, 0, 0)",
                uid, mobile,
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                        .encode("pass1234"));
        jdbcTemplate.update("INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?)",
                uid, roleId);
    }

    /**
     * 取会话 Cookie。
     *
     * @param response MockMvc 响应
     * @return 会话 Cookie；无则返回 {@code null}
     */
    protected Cookie sessionCookie(org.springframework.test.web.servlet.MvcResult response) {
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
     * 登录并取回访问令牌。
     *
     * @param mobile 登录账号
     * @return 访问令牌
     * @throws Exception 请求异常
     */
    protected String accessTokenOf(String mobile) throws Exception {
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
                        .param("mobile", mobile)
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

        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();
        assertThat(result.getResponse().getStatus()).as("令牌兑换须成功").isEqualTo(200);
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("access_token").asText();
    }
}
