package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.security.interfaces.RSAPublicKey;
import java.util.List;

import jakarta.servlet.http.Cookie;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;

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
 * 令牌定制器契约测试（task 4.1 / 4.5 / 4.7；design §4.3）。
 *
 * <p>走完整授权码流程，取回真实令牌后：
 * <ul>
 *   <li>用 JWKS 公钥**离线验签**（验签方无需任何共享密钥）；</li>
 *   <li>逐项断言 claims 集合与既有契约一致（网关 / YiBot 消费契约零变化）。</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureMockMvc
class TokenCustomizerTest extends MySqlTestSupport {

    /** 客户端密钥明文（与种子里 bcrypt 哈希对应的原��）。 */
    private static final String CLIENT_SECRET = System.getenv()
            .getOrDefault("USER_CENTER_CLIENT_SECRET", "user-center-dev-client-secret");

    private static final String AUTHORIZE_PATH = "/oauth/authorize";
    private static final String TOKEN_PATH = "/oauth/token";
    private static final String CODE_CHALLENGE =
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final long TEST_UID = 9001L;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private ObjectMapper objectMapper;

    /**
     * 清理数据并造一个测试用户。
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
                        + "VALUES (?, '13800009999', '测试用户', ?, 0, 0)",
                TEST_UID, new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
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
     * 完成「授权 → 门户登录 → 拿到授权码」。
     *
     * @param requestedScope 授权请求声明的 scope
     * @return 授权码
     * @throws Exception 请求异常
     */
    private String issueCode(String requestedScope) throws Exception {
        var authorize = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", requestedScope)
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();
        Cookie session = sessionCookie(authorize);

        var login = mockMvc.perform(post("/portal/login")
                        .param("mobile", "13800009999")
                        .param("password", "pass1234")
                        .cookie(session))
                .andReturn();

        // 登录响应未必重发 Cookie（Spring Session 复用既有会话）——沿用原 Cookie
        Cookie activeSession = sessionCookie(login) != null ? sessionCookie(login) : session;

        var resumed = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", requestedScope)
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256")
                        .cookie(activeSession))
                .andReturn();

        String location = resumed.getResponse().getHeader("Location");
        assertThat(location).as("须回跳并带授权码").isNotNull();
        return java.net.URLDecoder.decode(
                location.substring(location.indexOf("code=") + 5,
                        location.contains("&") ? location.indexOf("&") : location.length()),
                java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * 用授权码兑换令牌。
     *
     * @param code 授权码
     * @return 令牌响应 JSON
     * @throws Exception 请求异常
     */
    private JsonNode exchangeCode(String code) throws Exception {
        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", CODE_VERIFIER)
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }

    /**
     * 取 JWKS 公钥（验签方视角——只拿公钥即可离线验签）。
     *
     * @return 公钥集
     * @throws Exception 请求异常
     */
    private JWKSet fetchJwks() throws Exception {
        String body = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();
        return JWKSet.parse(body);
    }

    @Test
    @DisplayName("访问令牌以 RS256 签名，且可用 JWKS 公钥离线验签")
    void accessTokenIsRs256AndVerifiableWithPublicKey() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());

        assertThat(jwt.getHeader().getAlgorithm())
                .as("签名算法须为 RS256")
                .isEqualTo(JWSAlgorithm.RS256);

        JWKSet jwks = fetchJwks();
        JWK jwk = jwks.getKeys().get(0);
        RSAPublicKey publicKey = (RSAPublicKey) jwk.toRSAKey().toPublicKey();
        assertThat(jwt.verify(new RSASSAVerifier(publicKey)))
                .as("验签方仅凭 JWKS 公钥即可验签通过")
                .isTrue();
    }

    @Test
    @DisplayName("访问令牌携带既有身份声明集合（消费契约零变化）")
    void accessTokenCarriesLegacyClaimSet() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        assertThat(claims.get("sub").asText()).isEqualTo(String.valueOf(TEST_UID));
        assertThat(claims.get("uid").asText())
                .as("uid 以字符串承载（随授权记录入库，数值型不被 Jackson 白名单允许）")
                .isEqualTo(String.valueOf(TEST_UID));
        assertThat(claims.get("mobile").asText()).isEqualTo("13800009999");
        assertThat(claims.get("role").asText()).isEqualTo(SeedService.ROLE_USER);
        assertThat(claims.get("type").asText()).isEqualTo("access");
        assertThat(claims.get("jti").asText()).isNotBlank();
        assertThat(claims.get("iat").asLong()).isPositive();
        assertThat(claims.get("exp").asLong()).isPositive();
    }

    @Test
    @DisplayName("访问令牌携带首登强制改密标记（前端据此强制跳改密页）")
    void accessTokenCarriesMustChangePasswordFlag() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        assertThat(claims.has("must_change_pwd"))
                .as("首登强制改密标记须在令牌中（前端据此分流）")
                .isTrue();
        assertThat(claims.get("must_change_pwd").asInt())
                .as("测试账号未设强制改密标记")
                .isZero();
    }

    @Test
    @DisplayName("访问令牌携带姓名声明（前端展示当前登录人）")
    void accessTokenCarriesDisplayName() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        assertThat(claims.get("name").asText())
                .as("姓名声明供前端展示当前登录人")
                .isNotBlank();
    }

    @Test
    @DisplayName("访问令牌 scopes 为数组，且等于用户 RBAC 计算结果")
    void accessTokenScopesComeFromRbac() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        assertThat(claims.get("scopes").isArray())
                .as("scopes 须为数组（既有消费契约）")
                .isTrue();
        List<String> scopes = objectMapper.convertValue(claims.get("scopes"),
                new com.fasterxml.jackson.core.type.TypeReference<List<String>>() { });
        assertThat(scopes).containsExactlyInAnyOrder(
                "weather:*:read",
                "rights:9001:read",
                "rights:9001:write",
                "store:*:read",
                "kb:*:read");
    }

    @Test
    @DisplayName("客户端申请未注册的 scope 被协议层拒绝（invalid_scope）")
    void requestingUnregisteredScopeIsRejected() throws Exception {
        var authorize = mockMvc.perform(get(AUTHORIZE_PATH)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid kb:*:write admin:user:read")
                        .queryParam("code_challenge", CODE_CHALLENGE)
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();

        assertThat(authorize.getResponse().getStatus()).isEqualTo(302);
        assertThat(authorize.getResponse().getHeader("Location"))
                .as("客户端不得通过申请扩大授权——协议层直接拒绝")
                .contains("error=invalid_scope");
    }

    @Test
    @DisplayName("标准 scope 声明与 scopes claim 同源（均为用户 RBAC 结果）")
    void standardScopeClaimMatchesRbacScopes() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        List<String> scopes = objectMapper.convertValue(claims.get("scopes"),
                new com.fasterxml.jackson.core.type.TypeReference<List<String>>() { });
        assertThat(claims.get("scope").asText())
                .as("标准 scope 声明须与 scopes claim 同源")
                .isEqualTo(String.join(" ", scopes));
        assertThat(scopes)
                .as("签发的 scopes 一律来自用户 RBAC")
                .doesNotContain("kb:*:write")
                .doesNotContain("admin:user:read")
                .contains("kb:*:read");
    }

    @Test
    @DisplayName("访问令牌有效期 30 分钟")
    void accessTokenTtlIsThirtyMinutes() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));
        SignedJWT jwt = SignedJWT.parse(tokens.get("access_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        long ttl = claims.get("exp").asLong() - claims.get("iat").asLong();
        assertThat(ttl).isEqualTo(1800L);
    }

    @Test
    @DisplayName("id_token 含 iss / sub / aud / name / preferred_username / role")
    void idTokenCarriesOidcClaims() throws Exception {
        JsonNode tokens = exchangeCode(issueCode("openid"));

        assertThat(tokens.has("id_token")).as("scope 含 openid 时须附带 id_token").isTrue();
        SignedJWT jwt = SignedJWT.parse(tokens.get("id_token").asText());
        JsonNode claims = objectMapper.readTree(jwt.getPayload().toString());

        assertThat(claims.get("iss").asText()).isNotBlank();
        assertThat(claims.get("sub").asText()).isEqualTo(String.valueOf(TEST_UID));
        assertThat(claims.get("aud").asText()).isEqualTo("chatte");
        assertThat(claims.get("name").asText()).isEqualTo("测试用户");
        assertThat(claims.get("preferred_username").asText()).isEqualTo("13800009999");
        assertThat(claims.get("role").asText()).isEqualTo(SeedService.ROLE_USER);
    }
}
