package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.nio.charset.StandardCharsets;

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
import com.user.support.MySqlTestSupport;

/**
 * 公共客户端（SPA，无密钥）全流程测试（design §4.5；design D29）。
 *
 * <p>SPA 客户端是**公共客户端**：只凭 {@code client_id} + PKCE 认证——
 * 密钥若下发到浏览器产物，任何人取到产物即可冒充客户端。
 *
 * <p>AS 1.3.2 内置的公共客户端认证在**续期**场景要求携带 code_verifier
 * （授权码流专用），公共客户端无法续期——本项目以自定义客户端认证 provider
 * 补齐（刷新令牌本身就是续期凭据）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class PublicClientFlowTest extends MySqlTestSupport {

    private static final String CLIENT_ID = "station";
    private static final String REDIRECT_URI = "http://localhost:5174/callback";
    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String MOBILE = "13800008888";
    private static final String PASSWORD = "admin";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private ObjectMapper objectMapper;

    /**
     * 登记一个**公共客户端**（client_secret 为空）。
     */
    @BeforeEach
    void preparePublicClient() {
        jdbcTemplate.update("DELETE FROM sys_client");
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "client_secret, require_pkce, access_token_ttl_min, "
                        + "refresh_token_ttl_days, enabled) "
                        + "VALUES (?, 'Station 门户', ?, '[]', '', 1, 30, 7, 1)",
                CLIENT_ID, "[\"" + REDIRECT_URI + "\"]");
    }

    /**
     * 登录门户 + 授权，取得授权码。
     *
     * @return 授权码
     * @throws Exception 请求异常
     */
    private String authorizationCode() throws Exception {
        var authorize = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();
        Cookie session = firstCookie(authorize);

        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", MOBILE)
                        .param("password", PASSWORD)
                        .cookie(session))
                .andReturn();
        Cookie active = firstCookie(login) != null ? firstCookie(login) : session;

        var resumed = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(active))
                .andReturn();
        String location = resumed.getResponse().getHeader("Location");
        assertThat(location).as("须回跳并带授权码").isNotNull();
        return java.net.URLDecoder.decode(
                location.substring(location.indexOf("code=") + 5,
                        location.contains("&") ? location.indexOf("&") : location.length()),
                StandardCharsets.UTF_8);
    }

    /**
     * 取会话 Cookie。
     *
     * @param response MockMvc 响应
     * @return 首个会话 Cookie；无则返回 {@code null}
     */
    private Cookie firstCookie(org.springframework.test.web.servlet.MvcResult response) {
        Cookie[] cookies = response.getResponse().getCookies();
        return cookies == null || cookies.length == 0 ? null : cookies[0];
    }

    @Test
    @DisplayName("公共客户端：授权码 + PKCE 兑换（不投递 client_secret）")
    void publicClientExchangesCodeWithoutSecret() throws Exception {
        String code = authorizationCode();

        var result = mockMvc.perform(post("/oauth/token")
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", CLIENT_ID))
                .andReturn();

        assertThat(result.getResponse().getStatus()).as("令牌兑换须成功").isEqualTo(200);
        var json = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(json.get("access_token").asText()).isNotBlank();
        assertThat(json.get("refresh_token").asText()).as("公共客户端也须拿到刷新令牌").isNotBlank();
    }

    @Test
    @DisplayName("公共客户端：续期只凭 client_id + refresh_token（前端不持密钥）")
    void publicClientRefreshesWithoutSecret() throws Exception {
        String code = authorizationCode();
        var exchanged = mockMvc.perform(post("/oauth/token")
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", CLIENT_ID))
                .andReturn();
        String refreshToken = objectMapper
                .readTree(exchanged.getResponse().getContentAsString())
                .get("refresh_token").asText();

        var result = mockMvc.perform(post("/oauth/token")
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken)
                        .param("client_id", CLIENT_ID))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("公共客户端续期须成功（不得 invalid_client）；实际响应=%s",
                        result.getResponse().getContentAsString())
                .isEqualTo(200);
        var json = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(json.get("access_token").asText()).isNotBlank();
    }
}
