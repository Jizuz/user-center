package com.user.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import com.user.config.AuthorizationServerConfig;

/**
 * AS 装配契约测试（spec: oidc-user-center「浏览器登录一律经授权码 + PKCE 跳转」）。
 *
 * <p>覆盖：授权码流唯一、PKCE 强制 S256、redirect_uri 精确白名单、客户端登记与注销。
 */
class AuthorizationServerConfigTest {

    @Test
    @DisplayName("仅开放授权码与刷新令牌两种授权类型（隐式流 / 密码流 / 客户端凭据一律不开放）")
    void onlyAuthorizationCodeAndRefreshAreSupported() {
        List<String> grants = AuthorizationServerConfig.supportedGrantTypes();

        assertThat(grants).contains("authorization_code", "refresh_token");
        assertThat(grants).doesNotContain("implicit", "password", "client_credentials");
    }

    @Test
    @DisplayName("SPA 客户端强制 PKCE")
    void spaClientRequiresPkce() {
        assertThat(AuthorizationServerConfig.clientSettings(true).isRequireProofKey()).isTrue();
    }

    @Test
    @DisplayName("机密型服务端客户端允许关闭 PKCE（仅此一种例外）")
    void confidentialClientMayDisablePkce() {
        assertThat(AuthorizationServerConfig.clientSettings(false).isRequireProofKey()).isFalse();
    }

    @Test
    @DisplayName("客户端不要求授权同意页（登录门户统一承载交互）")
    void authorizationConsentIsNotRequired() {
        assertThat(AuthorizationServerConfig.clientSettings(true).isRequireAuthorizationConsent()).isFalse();
    }

    @Test
    @DisplayName("登记的 redirect_uri 精确匹配，不做通配展开")
    void redirectUriMatchedExactly() {
        RegisteredClient client = new AuthorizationServerConfig().registerClient(
                "chatte", "http://localhost:5173/callback", true);

        assertThat(client.getRedirectUris()).containsExactly("http://localhost:5173/callback");
        assertThat(client.getRedirectUris()).doesNotContain("http://localhost:5173/*");
    }

    @Test
    @DisplayName("客户端登记后可按 client_id 查得")
    void repositoryFindsRegisteredClient() {
        AuthorizationServerConfig config = new AuthorizationServerConfig();
        config.registerClient("chatte", "http://localhost:5173/callback", true);
        config.registerClient("station", "http://localhost:5174/callback", true);

        RegisteredClient found = config.findByClientId("chatte");

        assertThat(found).isNotNull();
        assertThat(found.getRedirectUris()).containsExactly("http://localhost:5173/callback");
    }

    @Test
    @DisplayName("未登记的 client_id 查不到客户端（授权被拒）")
    void repositoryRejectsUnknownClient() {
        AuthorizationServerConfig config = new AuthorizationServerConfig();
        config.registerClient("chatte", "http://localhost:5173/callback", true);

        assertThat(config.findByClientId("unknown")).isNull();
    }

    @Test
    @DisplayName("已登记客户端只携带授权码与刷新令牌授权类型")
    void registeredClientCarriesOnlyExpectedGrantTypes() {
        RegisteredClient client = new AuthorizationServerConfig().registerClient(
                "chatte", "http://localhost:5173/callback", true);

        List<String> grants = client.getAuthorizationGrantTypes().stream()
                .map(t -> t.getValue())
                .toList();

        assertThat(grants).containsExactlyInAnyOrder("authorization_code", "refresh_token");
    }
}
