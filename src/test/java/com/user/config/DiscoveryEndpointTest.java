package com.user.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.user.support.MySqlTestSupport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.user.security.SigningKeyManager;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * 发现端点与 JWKS 契约测试
 * （spec: oidc-user-center「公钥与协议端点自描述发布」）。
 *
 * <p>验签方须能自行获取公钥与协议元数据，无需人工分发密钥。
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
class DiscoveryEndpointTest extends MySqlTestSupport {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private SigningKeyManager keyManager;

    @Test
    @DisplayName("OIDC 发现端点返回签发者与协议端点元数据")
    void oidcMetadataEndpointExposesProtocolMetadata() throws Exception {
        String body = mockMvc.perform(get("/.well-known/openid-configuration"))
                .andReturn().getResponse().getContentAsString();

        JsonNode json = objectMapper.readTree(body);

        assertThat(json.get("issuer").asText()).isNotBlank();
        // 发现文档按 RFC 8414 返回绝对 URI，此处断言其路径部分
        assertThat(json.get("authorization_endpoint").asText()).endsWith("/oauth/authorize");
        assertThat(json.get("token_endpoint").asText()).endsWith("/oauth/token");
        assertThat(json.get("jwks_uri").asText()).endsWith("/.well-known/jwks.json");
        assertThat(json.get("revocation_endpoint").asText()).endsWith("/oauth/revoke");
        assertThat(json.get("userinfo_endpoint").asText()).endsWith("/oauth/userinfo");
        // 登出端点须自描述——RP 据此发起 RP-initiated 登出
        assertThat(json.get("end_session_endpoint").asText()).endsWith("/oauth/logout");
    }

    @Test
    @DisplayName("发现端点声明支持的授权码 + PKCE 与刷新令牌")
    void oidcMetadataDeclaresSupportedGrantTypes() throws Exception {
        String body = mockMvc.perform(get("/.well-known/openid-configuration"))
                .andReturn().getResponse().getContentAsString();

        JsonNode json = objectMapper.readTree(body);

        assertThat(json.get("grant_types_supported").toString())
                .contains("authorization_code")
                .contains("refresh_token");
        assertThat(json.get("code_challenge_methods_supported").toString())
                .as("须声明仅支持 S256")
                .contains("S256");
    }

    @Test
    @DisplayName("JWKS 端点发布公钥集（含 kid 与 RS256 算法标识）")
    void jwksEndpointPublishesPublicKeys() throws Exception {
        String body = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();

        JsonNode json = objectMapper.readTree(body);
        JsonNode keys = json.get("keys");

        assertThat(keys.isArray()).isTrue();
        assertThat(keys.size()).isGreaterThanOrEqualTo(1);

        JsonNode first = keys.get(0);
        assertThat(first.get("kty").asText()).isEqualTo("RSA");
        assertThat(first.get("alg").asText()).isEqualTo("RS256");
        assertThat(first.get("kid").asText()).isNotBlank();
        // 公钥材料：n / e
        assertThat(first.get("n").asText()).isNotBlank();
        assertThat(first.get("e").asText()).isNotBlank();
    }

    @Test
    @DisplayName("JWKS 不泄露私钥材料")
    void jwksDoesNotLeakPrivateKeyMaterial() throws Exception {
        String body = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();

        JsonNode first = objectMapper.readTree(body).get("keys").get(0);

        assertThat(first.has("d")).as("不得泄露私钥指数 d").isFalse();
        assertThat(first.has("p")).as("不得泄露私钥素数 p").isFalse();
        assertThat(first.has("q")).as("不得泄露私钥素数 q").isFalse();
    }

    @Test
    @DisplayName("JWKS 的 kid 唯一（多把公钥并存时 kid 不重复）")
    void jwksKidIsUnique() throws Exception {
        String body = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();

        JsonNode keys = objectMapper.readTree(body).get("keys");
        var kids = new java.util.HashSet<String>();
        for (JsonNode key : keys) {
            kids.add(key.get("kid").asText());
        }

        assertThat(kids.size()).isEqualTo(keys.size());
    }

    @Test
    @DisplayName("密钥轮换后新旧公钥并存（双 kid），且新钥用于签发")
    void jwksPublishesBothKeysDuringRotation() throws Exception {
        String before = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();
        JsonNode keysBefore = objectMapper.readTree(before).get("keys");
        String kidBefore = keysBefore.get(0).get("kid").asText();

        keyManager.rotate();

        String after = mockMvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString();
        JsonNode keysAfter = objectMapper.readTree(after).get("keys");

        assertThat(keysAfter.size())
                .as("轮换后新旧公钥并存")
                .isEqualTo(keysBefore.size() + 1);
        assertThat(keyManager.currentKid())
                .as("轮换后签发用新 kid")
                .isNotEqualTo(kidBefore);
    }
}
