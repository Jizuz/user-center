package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.user.support.MySqlTestSupport;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * 授权端点契约测试（spec: oidc-user-center「浏览器登录一律经授权码 + PKCE 跳转」）。
 *
 * <p>直接打授权端点，验证协议层约束真实生效：
 * <ul>
 *   <li>授权码流唯一（仅 {@code response_type=code}）；</li>
 *   <li>强制 PKCE（缺 {@code code_challenge} 即拒绝，不签发授权码）；</li>
 *   <li>redirect_uri 精确匹配白名单（不在白名单即拒绝，且不得重定向至该地址）；</li>
 *   <li>未登记 client_id 被拒绝。</li>
 * </ul>
 *
 * <p>注意：GET 请求的参数必须走 {@code queryParam}——AS 的 {@code getQueryParameters}
 * 只读取原始 query string 中的参数。
 */
@SpringBootTest(properties = {
        "spring.cloud.nacos.discovery.enabled=false",
        "spring.cloud.nacos.discovery.fail-fast=false",
        "spring.autoconfigure.exclude="
                + "org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.session.SessionAutoConfiguration"
})
@AutoConfigureMockMvc
class AuthorizationEndpointTest extends MySqlTestSupport {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    /**
     * 客户端注册以 sys_client 表为权威（design §存储设计）——每个用例前重建基线客户端。
     */
    @org.junit.jupiter.api.BeforeEach
    void seedClients() {
        jdbcTemplate.update("DELETE FROM sys_client");
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "require_pkce, access_token_ttl_min, refresh_token_ttl_days, enabled) "
                        + "VALUES ('chatte', 'Chatte 用户端', "
                        + "'[\"http://localhost:5173/callback\"]', '[]', 1, 30, 7, 1)");
    }

    private static String pkceChallenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @WithMockUser
    @DisplayName("合法授权请求（PKCE + 白名单回调）签发授权码并回跳登记的回调地址")
    void validAuthorizationIssuesCodeToRegisteredRedirectUri() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("state", "state-xyz")
                        .queryParam("code_challenge", pkceChallenge("verifier-abc"))
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location)
                .as("合法授权应回跳至登记的回调地址")
                .startsWith("http://localhost:5173/callback")
                .contains("code=")
                .contains("state=state-xyz");
    }

    @Test
    @WithMockUser
    @DisplayName("缺少 PKCE 挑战时被拒绝（不签发授权码）")
    void missingPkceChallengeIsRejected() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid"))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location)
                .as("缺 PKCE 时须以 OAuth2 错误拒绝授权")
                .contains("error=invalid_request")
                .doesNotContain("code=");
    }

    @Test
    @WithMockUser
    @DisplayName("PKCE 挑战方法非 S256 时被拒绝")
    void nonS256PkceMethodIsRejected() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", pkceChallenge("verifier-abc"))
                        .queryParam("code_challenge_method", "plain"))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location)
                .as("非 S256 挑战方法须被拒绝")
                .contains("error=invalid_request")
                .doesNotContain("code=");
    }

    @Test
    @WithMockUser
    @DisplayName("redirect_uri 不在白名单时授权被拒绝（不重定向至该地址）")
    void redirectUriOutsideWhitelistIsRejected() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://evil.example.com/steal")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", pkceChallenge("verifier-abc"))
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location == null ? "" : location)
                .as("不得重定向至白名单外的回调地址")
                .doesNotContain("evil.example.com");
        assertThat(result.getResponse().getStatus())
                .as("白名单外的回调地址须被拒绝")
                .isEqualTo(400);
    }

    @Test
    @WithMockUser
    @DisplayName("未登记的 client_id 被拒绝（不签发授权码）")
    void unknownClientIsRejected() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "not-registered")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", pkceChallenge("verifier-abc"))
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location == null ? "" : location)
                .as("未登记客户端不得拿到授权码")
                .doesNotContain("code=");
    }

    @Test
    @WithMockUser
    @DisplayName("非 code 的 response_type 被拒绝")
    void nonCodeResponseTypeIsRejected() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "token")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge", pkceChallenge("verifier-abc"))
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();

        String location = result.getResponse().getHeader("Location");
        assertThat(location == null ? "" : location)
                .as("仅授权码流被支持")
                .doesNotContain("code=");
    }
}
