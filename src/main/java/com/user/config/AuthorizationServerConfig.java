package com.user.config;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Component;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

/**
 * AS 客户端与授权类型装配（spec: oidc-user-center「浏览器登录一律经授权码 + PKCE 跳转」）。
 *
 * <p>协议端点由 Spring Authorization Server 装配，本类只承载**策略**：开放哪几种授权类型、
 * 客户端如何登记（PKCE 强制 / redirect_uri 精确白名单 / 授权同意页豁免）。
 *
 * <p>关键约束（design D3）：
 * <ul>
 *   <li>仅开放 {@code authorization_code} 与 {@code refresh_token}——隐式流在 Spring Security 6 已移除，
 *       密码流与客户端凭据流一律不开放（后者是服务身份通道，与用户身份两个签发权威不合并）；</li>
 *   <li>SPA 客户端强制 PKCE（{@code requireProofKey}），仅允许机密型服务端客户端关闭；</li>
 *   <li>redirect_uri 精确匹配，不做通配展开。</li>
 * </ul>
 */
@Component
public class AuthorizationServerConfig {

    /** 开放的用户授权类型（其余一律不开放）。 */
    private static final List<String> SUPPORTED_GRANT_TYPES = List.of(
            AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
            AuthorizationGrantType.REFRESH_TOKEN.getValue());

    /** 客户端登记存储：client_id -> RegisteredClient。 */
    private final Map<String, RegisteredClient> clients = new LinkedHashMap<>();

    /**
     * 本 AS 开放的授权类型。
     *
     * @return 授权类型标识列表（不含 implicit / password / client_credentials）
     */
    public static List<String> supportedGrantTypes() {
        return SUPPORTED_GRANT_TYPES;
    }

    /**
     * 客户端设置。
     *
     * @param requirePkce 是否强制 PKCE（SPA 客户端传 true）
     * @return 客户端设置
     */
    public static ClientSettings clientSettings(boolean requirePkce) {
        return ClientSettings.builder()
                .requireProofKey(requirePkce)
                // 交互统一由登录门户承载，AS 不再弹同意页
                .requireAuthorizationConsent(false)
                .build();
    }

    /**
     * 构造并登记一个客户端。
     *
     * <p>实例方法：登记结果对本实例的 {@link #findByClientId(String)} 可见——
     * 未登记的 client_id 在授权端点被拒绝。
     *
     * @param clientId 客户端标识
     * @param redirectUri 回调地址（精确白名单，不做通配）
     * @param requirePkce 是否强制 PKCE
     * @return 登记后的客户端
     */
    public RegisteredClient registerClient(
            String clientId, String redirectUri, boolean requirePkce) {
        RegisteredClient client = RegisteredClient.withId(clientId)
                .clientId(clientId)
                .clientSecret("{noop}secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(redirectUri)
                .scope("openid")
                .clientSettings(clientSettings(requirePkce))
                .tokenSettings(TokenSettings.builder().build())
                .build();
        clients.put(clientId, client);
        return client;
    }

    /**
     * 按 client_id 查客户端。
     *
     * @param clientId 客户端标识
     * @return 客户端；未登记时返回 {@code null}（授权端点据此拒绝）
     */
    public RegisteredClient findByClientId(String clientId) {
        return clients.get(clientId);
    }

    /**
     * 暴露为 AS 所需的客户端仓储。
     *
     * <p>实现 {@code save} / {@code findById} / {@code findByClientId} 三个方法——
     * AS 在授权码与令牌兑换路径上按 client_id 查客户端，未登记即拒绝。
     *
     * @return 客户端仓储
     */
    public RegisteredClientRepository registeredClientRepository() {
        return new RegisteredClientRepository() {
            @Override
            public void save(RegisteredClient client) {
                clients.put(client.getClientId(), client);
            }

            @Override
            public RegisteredClient findById(String id) {
                return clients.get(id);
            }

            @Override
            public RegisteredClient findByClientId(String clientId) {
                return clients.get(clientId);
            }
        };
    }
}
