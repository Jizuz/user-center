package com.user.repository;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import com.user.support.MySqlTestSupport;

/**
 * sys_client 客户端仓储测试（task 2.8 / 2.9）。
 *
 * <p>客户端注册以表为权威来源——管理台改动后立即对授权端点生效，无需重启。
 */
@SpringBootTest
class SysClientRegisteredClientRepositoryTest extends MySqlTestSupport {

    @Autowired
    private SysClientRegisteredClientRepository repository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    /**
     * 清理客户端表。
     */
    @BeforeEach
    void clean() {
        jdbcTemplate.update("DELETE FROM sys_client");
    }

    private void insertClient(String clientId, String redirectUris, int requirePkce, int enabled) {
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, "
                        + "post_logout_uris, require_pkce, access_token_ttl_min, "
                        + "refresh_token_ttl_days, enabled) "
                        + "VALUES (?, '测试客户端', ?, '[]', ?, 30, 7, ?)",
                clientId, redirectUris, requirePkce, enabled);
    }

    @Test
    @DisplayName("按 client_id 查得客户端")
    void findsByClientId() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 1);

        RegisteredClient client = repository.findByClientId("chatte");

        assertThat(client).isNotNull();
        assertThat(client.getClientId()).isEqualTo("chatte");
    }

    @Test
    @DisplayName("redirect_uri 按表内容精确匹配（不做通配展开）")
    void redirectUrisAreExact() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 1);

        RegisteredClient client = repository.findByClientId("chatte");

        assertThat(client.getRedirectUris())
                .containsExactly("http://localhost:5173/callback")
                .doesNotContain("http://localhost:5173/*");
    }

    @Test
    @DisplayName("公共客户端（client_secret 为空）：注册 NONE 认证方式（前端免密钥，配合 PKCE）")
    void publicClientRegistersNoneAuthenticationMethod() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 1);

        RegisteredClient client = repository.findByClientId("chatte");

        assertThat(client.getClientSecret()).isNull();
        assertThat(client.getClientAuthenticationMethods())
                .as("公共客户端须支持 NONE（无密钥）认证")
                .contains(ClientAuthenticationMethod.NONE);
    }

    @Test
    @DisplayName("机密客户端（有密钥）：不得注册 NONE（否则密钥形同虚设，可无密钥认证）")
    void confidentialClientMustNotRegisterNone() {
        insertClient("svc", "[\"http://svc/callback\"]", 0, 1);
        jdbcTemplate.update(
                "UPDATE sys_client SET client_secret = ? WHERE client_id = 'svc'",
                "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy");

        RegisteredClient client = repository.findByClientId("svc");

        assertThat(client.getClientSecret()).isNotNull();
        assertThat(client.getClientAuthenticationMethods())
                .as("机密客户端不得再接受 NONE——否则密钥可被完全绕过")
                .doesNotContain(ClientAuthenticationMethod.NONE);
        assertThat(client.getClientAuthenticationMethods())
                .contains(ClientAuthenticationMethod.CLIENT_SECRET_POST);
    }

    @Test
    @DisplayName("require_pkce=1 时强制 PKCE")
    void pkceIsEnforcedFromTable() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 1);

        RegisteredClient client = repository.findByClientId("chatte");

        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    }

    @Test
    @DisplayName("require_pkce=0 时允许关闭（机密型服务端客户端）")
    void pkceCanBeDisabledForConfidentialClient() {
        insertClient("server-app", "[\"https://app.example.com/cb\"]", 0, 1);

        RegisteredClient client = repository.findByClientId("server-app");

        assertThat(client.getClientSettings().isRequireProofKey()).isFalse();
    }

    @Test
    @DisplayName("停用的客户端查不到（授权被拒）")
    void disabledClientIsNotFound() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 0);

        assertThat(repository.findByClientId("chatte")).isNull();
    }

    @Test
    @DisplayName("未登记的 client_id 查不到")
    void unknownClientIsNotFound() {
        assertThat(repository.findByClientId("not-registered")).isNull();
    }

    @Test
    @DisplayName("客户端只携带授权码与刷新令牌授权类型")
    void onlyExpectedGrantTypes() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 1);

        RegisteredClient client = repository.findByClientId("chatte");

        assertThat(client.getAuthorizationGrantTypes())
                .extracting(t -> t.getValue())
                .containsExactlyInAnyOrder("authorization_code", "refresh_token");
    }

    @Test
    @DisplayName("按 id 查得客户端")
    void findsById() {
        insertClient("chatte", "[\"http://localhost:5173/callback\"]", 1, 1);

        String id = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_client WHERE client_id = 'chatte'", String.class);

        assertThat(repository.findById(id)).isNotNull();
    }
}
