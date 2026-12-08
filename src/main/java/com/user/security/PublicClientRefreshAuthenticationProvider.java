package com.user.security;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * 公共客户端的**续期**客户端认证（design §4.5；design D29）。
 *
 * <p>背景：AS 1.3.2 内置的 {@code PublicClientAuthenticationProvider} 对公共客户端
 * 一律要求携带 {@code code_verifier}——那是<b>授权码流</b>的 PKCE 校验。续期请求
 * 天然没有 {@code code_verifier}，于是公共客户端无法续期（{@code invalid_client}）。
 *
 * <p>本 provider 只接管**续期**：公共客户端凭 {@code client_id} + {@code refresh_token}
 * 认证（刷新令牌本身就是续期凭据）；其余请求一律交回内置 provider
 * （授权码流仍走完整的 PKCE 校验，机密客户端仍走密钥校验）。
 *
 * <p>返回 {@code null} 表示「本 provider 不处理」，由后续 provider 接手。
 */
public class PublicClientRefreshAuthenticationProvider implements AuthenticationProvider {

    /** 续期的 grant_type。 */
    private static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";

    private final RegisteredClientRepository clients;

    /**
     * 构造 provider。
     *
     * @param clients 客户端注册仓储
     */
    public PublicClientRefreshAuthenticationProvider(RegisteredClientRepository clients) {
        this.clients = clients;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return OAuth2ClientAuthenticationToken.class.isAssignableFrom(authentication);
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        if (!(authentication instanceof OAuth2ClientAuthenticationToken token)) {
            return null;
        }
        // 只处理公共客户端（无密钥认证方式）
        if (!ClientAuthenticationMethod.NONE.equals(token.getClientAuthenticationMethod())) {
            return null;
        }
        // 只处理续期；授权码流交回内置 provider（含 PKCE 校验）
        Object grantType = token.getAdditionalParameters().get("grant_type");
        if (!GRANT_TYPE_REFRESH_TOKEN.equals(grantType)) {
            return null;
        }
        String clientId = token.getPrincipal() != null ? token.getPrincipal().toString() : null;
        if (clientId == null || clientId.isBlank()) {
            return null;
        }
        RegisteredClient client = this.clients.findByClientId(clientId);
        if (client == null) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
        }
        if (client.getClientSecret() != null) {
            // 机密客户端不走公共客户端通道（密钥认证由内置 provider 处理）
            return null;
        }
        return new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.NONE, null);
    }
}
