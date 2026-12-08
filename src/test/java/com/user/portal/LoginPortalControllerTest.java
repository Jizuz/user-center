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
 * 登录门户端点测试（task 3.2 / 3.3；design §6.2）。
 *
 * <p>门户提交经网关统一域（与协议端点同域）——会话 Cookie 落该域（design D8）。
 *
 * <p>会话连续性用 **Spring Session Cookie** 串联（会话存 Redis）——
 * 这同时验证了多实例共享会话的前提：跨请求认得出同一会话。
 */
@SpringBootTest
@AutoConfigureMockMvc
class LoginPortalControllerTest extends MySqlTestSupport {

    private static final String AUTHORIZE_PATH = "/oauth/authorize";
    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private ObjectMapper objectMapper;

    /**
     * 清理用户与客户端数据（保留角色与 scope 字典）。
     */
    @BeforeEach
    void clean() {
        seedService.seed();
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_user WHERE mobile <> 'admin'");
        jdbcTemplate.update("DELETE FROM sys_client");
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "require_pkce, access_token_ttl_min, refresh_token_ttl_days, enabled) "
                        + "VALUES ('chatte', 'Chatte 用户端', "
                        + "'[\"http://localhost:5173/callback\"]', '[]', 1, 30, 7, 1)");
    }

    /**
     * 取会话 Cookie。
     *
     * @param response MockMvc 响应
     * @return 首个会话 Cookie；无则返回 {@code null}
     */
    private Cookie sessionCookie(org.springframework.test.web.servlet.MvcResult response) {
        Cookie[] cookies = response.getResponse().getCookies();
        return cookies == null || cookies.length == 0 ? null : cookies[0];
    }

    /**
     * 发起未认证授权请求。
     *
     * @param cookie 已有会话 Cookie（可为 {@code null}）
     * @return MockMvc 结果
     * @throws Exception 请求异常
     */
    private org.springframework.test.web.servlet.MvcResult authorize(Cookie cookie)
            throws Exception {
        var request = get(AUTHORIZE_PATH)
                .queryParam("response_type", "code")
                .queryParam("client_id", "chatte")
                .queryParam("redirect_uri", "http://localhost:5173/callback")
                .queryParam("scope", "openid")
                .queryParam("code_challenge", CODE_CHALLENGE)
                .queryParam("code_challenge_method", "S256");
        if (cookie != null) {
            request = request.cookie(cookie);
        }
        return mockMvc.perform(request).andReturn();
    }

    @Test
    @DisplayName("未登录访问授权端点被引导至登录门户（AS 登录入口唯一）")
    void unauthenticatedAuthorizationRedirectsToPortal() throws Exception {
        var result = authorize(null);

        assertThat(result.getResponse().getStatus()).isEqualTo(302);
        assertThat(result.getResponse().getHeader("Location"))
                .as("未登录须被引导至统一登录门户")
                .contains("/portal/login");
    }

    @Test
    @DisplayName("门户登录成功：建户、建立会话，并续签挂起的授权请求")
    void loginSucceedsAndResumesAuthorization() throws Exception {
        Cookie session = sessionCookie(authorize(null));

        var result = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("门户登录成功应重定向回授权请求")
                .isEqualTo(302);
        assertThat(result.getResponse().getHeader("Location")).contains(AUTHORIZE_PATH);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = '13800001234'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    @DisplayName("门户登录成功后凭同一会话即可拿到授权码（SSO 续签）")
    void authorizationResumesAfterPortalLogin() throws Exception {
        Cookie session = sessionCookie(authorize(null));

        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        Cookie afterLogin = sessionCookie(login);
        assertThat(afterLogin).as("登录后须持有会话 Cookie").isNotNull();

        var result = authorize(afterLogin);

        assertThat(result.getResponse().getStatus()).isEqualTo(302);
        assertThat(result.getResponse().getHeader("Location"))
                .as("登录后应回跳回调地址并带授权码")
                .startsWith("http://localhost:5173/callback")
                .contains("code=");
    }

    @Test
    @DisplayName("会话失效后重新授权须再次认证（不得静默放行）")
    void expiredSessionRequiresAuthenticationAgain() throws Exception {
        Cookie session = sessionCookie(authorize(null));

        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        // 丢弃会话 Cookie——模拟会话失效
        var result = authorize(null);

        assertThat(result.getResponse().getStatus()).isEqualTo(302);
        assertThat(result.getResponse().getHeader("Location"))
                .as("无会话时须重新认证")
                .contains("/portal/login");
    }

    @Test
    @DisplayName("门户入口：已登录且同源 return 时返回真正的 302")
    void portalEntryReturnsRealRedirect() throws Exception {
        Cookie session = sessionCookie(authorize(null));
        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        // 防会话固定：登录后会话 id 变更，须用新 Cookie
        Cookie afterLogin = sessionCookie(login);
        var result = mockMvc.perform(get("/portal/login")
                        .queryParam("return", "http://localhost" + AUTHORIZE_PATH)
                        .cookie(afterLogin))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("门户入口须是 302 重定向，而不是 200 + 文本")
                .isEqualTo(302);
        assertThat(result.getResponse().getHeader("Location"))
                .as("同源回跳地址须被续签")
                .contains(AUTHORIZE_PATH);
        assertThat(result.getResponse().getContentAsString())
                .as("响应体不得再出现 redirect: 字面量")
                .doesNotContain("redirect:");
    }

    @Test
    @DisplayName("门户入口：未登录时输出登录表单（不把浏览器打回授权端点形成重定向环）")
    void portalEntryServesLoginFormWhenUnauthenticated() throws Exception {
        var result = mockMvc.perform(get("/portal/login")
                        .queryParam("return", "http://localhost/oauth/authorize"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(result.getResponse().getContentType()).contains("text/html");
        assertThat(result.getResponse().getContentAsString())
                .as("须渲染可提交到 /portal/login 的登录表单")
                .contains("/portal/login");
    }

    @Test
    @DisplayName("门户入口：跨站 return 被拒（防开放重定向）")
    void portalEntryRejectsOffsiteReturn() throws Exception {
        Cookie session = sessionCookie(authorize(null));
        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        Cookie afterLogin = sessionCookie(login);
        var result = mockMvc.perform(get("/portal/login")
                        .queryParam("return", "https://evil.example.com/steal")
                        .cookie(afterLogin))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location == null || !location.contains("evil.example.com"))
                .as("不得跳转到站外地址，实际 Location=%s", location)
                .isTrue();
    }

    @Test
    @DisplayName("门户登录失败：返回统一业务码 40105 与统一提示")
    void loginFailureReturnsUnifiedBizCode() throws Exception {
        accountService().authenticateOrRegister("13800001234", "pass1234");

        var result = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "wrong-pass"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        var json = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(json.get("code").asInt()).isEqualTo(40105);
        assertThat(json.get("msg").asText()).isEqualTo("手机号或密码错误");
    }

    @Test
    @DisplayName("门户登录失败响应带 trace_id 与 data（平台统一响应结构）")
    void failureResponseCarriesTraceId() throws Exception {
        accountService().authenticateOrRegister("13800001234", "pass1234");

        var result = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800001234")
                        .param("password", "wrong-pass"))
                .andReturn();

        var json = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(json.has("trace_id")).isTrue();
        assertThat(json.has("data")).isTrue();
    }

    /**
     * 取账号服务（构造登录失败前置数据用）。
     *
     * @return 账号服务
     */
    private UserAccountService accountService() {
        return new UserAccountService(jdbcTemplate,
                new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12));
    }
}
