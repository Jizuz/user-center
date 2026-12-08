package com.user.repository;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Repository;

/**
 * 基于 {@code sys_client} 表的 OIDC 客户端仓储（task 2.8 / 2.9）。
 *
 * <p>取代 AS 装配期的内存仓储兜底——客户端注册以表为权威来源，
 * 管理台（Station）改 redirect_uri / PKCE 开关后**立即对授权端点生效**，
 * 无需重启服务。
 *
 * <p>约束（spec: oidc-user-center）：
 * <ul>
 *   <li>仅开放 {@code authorization_code} 与 {@code refresh_token} 两种授权类型；</li>
 *   <li>{@code redirect_uris} 精确匹配，不做通配展开；</li>
 *   <li>{@code require_pkce=1} 时强制 PKCE；</li>
 *   <li>{@code enabled=0} 的客户端一律拒绝。</li>
 * </ul>
 */
@Repository
public class SysClientRegisteredClientRepository implements RegisteredClientRepository {

    private static final Logger log =
            LoggerFactory.getLogger(SysClientRegisteredClientRepository.class);

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final org.springframework.core.env.Environment environment;

    /**
     * 构造客户端仓储。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板（仅 user.* 权限）
     * @param objectMapper JSON 序列化器
     * @param environment 运行环境（判定是否为 test profile）
     */
    public SysClientRegisteredClientRepository(
            @Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            org.springframework.core.env.Environment environment) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
        this.environment = environment;
    }

    @Override
    public void save(RegisteredClient client) {
        // 客户端注册由管理台（/admin/client）负责写表；AS 侧只读
        throw new UnsupportedOperationException("客户端注册由管理接口写入 sys_client 表");
    }

    @Override
    public RegisteredClient findById(String id) {
        List<RegisteredClient> clients = jdbcTemplate.query(
                "SELECT * FROM sys_client WHERE id = ?", this::mapRow, id);
        return clients.isEmpty() ? null : clients.get(0);
    }

    @Override
    public RegisteredClient findByClientId(String clientId) {
        List<RegisteredClient> clients = jdbcTemplate.query(
                "SELECT * FROM sys_client WHERE client_id = ?", this::mapRow, clientId);
        return clients.isEmpty() ? null : clients.get(0);
    }

    /**
     * 测试 profile 下追加的授权类型（生产 profile 为空）。
     *
     * @return 授权类型集合
     */
    private java.util.List<AuthorizationGrantType> grantTypesOfTestProfile() {
        if (this.environment == null
                || !this.environment.matchesProfiles("test")) {
            return java.util.List.of();
        }
        return java.util.List.of(
                com.user.security.testtoken.TestTokenGrantType.GRANT_TYPE);
    }

    /**
     * 行映射：表行 → 客户端。
     *
     * @param rs 结果集
     * @param rowNum 行号
     * @return 客户端
     * @throws java.sql.SQLException SQL 异常
     */
    private RegisteredClient mapRow(java.sql.ResultSet rs, int rowNum)
            throws java.sql.SQLException {
        // 停用的客户端一律视为未登记——授权端点据此拒绝
        if (rs.getInt("enabled") != 1) {
            return null;
        }

        String clientSecret = rs.getString("client_secret");
        boolean confidential = clientSecret != null && !clientSecret.isBlank();
        // 先取出再进 builder——lambda 内不可抛 SQLException
        List<String> redirectUris = parseJsonArray(rs.getString("redirect_uris"));
        List<String> postLogoutUris = parseJsonArray(rs.getString("post_logout_uris"));

        RegisteredClient.Builder builder = RegisteredClient.withId(rs.getString("id"))
                .clientId(rs.getString("client_id"))
                // 机密客户端的密钥以 bcrypt 哈希入库；公共客户端无密钥
                .clientSecret(confidential ? clientSecret : null)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                // 测试专用 grant：仅 test profile 登记（生产 profile 客户端无此授权类型，
                // 即使请求到达也会被拒——见 design D9）
                .authorizationGrantTypes(grants -> grants.addAll(grantTypesOfTestProfile()))
                .redirectUris(uris -> uris.addAll(redirectUris))
                .postLogoutRedirectUris(uris -> uris.addAll(postLogoutUris))
                .scope("openid")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(rs.getInt("require_pkce") == 1)
                        .requireAuthorizationConsent(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(rs.getInt("access_token_ttl_min")))
                        .refreshTokenTimeToLive(Duration.ofDays(rs.getInt("refresh_token_ttl_days")))
                        .build());

        // 客户端认证方式：
        // - 机密客户端：Basic（请求头）与 Post（表单）两种密钥传递方式；
        //   **不得**注册 NONE——否则密钥可被完全绕过（形同虚设）；
        // - 公共客户端（无密钥）：仅 NONE，配合 PKCE 兜底。
        if (confidential) {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST);
        } else {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
        }
        return builder.build();
    }

    /**
     * 解析 JSON 数组字符串。
     *
     * @param json JSON 数组文本
     * @return 元素集合
     */
    private List<String> parseJsonArray(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        try {
            return objectMapper.readValue(json,
                    new com.fasterxml.jackson.core.type.TypeReference<List<String>>() { });
        } catch (Exception e) {
            log.warn("parse client uri array failed: {}", json, e);
            return List.of();
        }
    }
}
