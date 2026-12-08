package com.user.security;

import java.util.HashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * 公共客户端的**续期**客户端认证转换器（design §4.5；design D29）。
 *
 * <p>AS 1.3.2 内置的 {@code PublicClientAuthenticationConverter} 只匹配
 * 「授权码流 + 带 code_verifier」的令牌请求——续期请求两者皆无，
 * 于是**根本无法产生客户端认证凭据**（{@code invalid_client}）。
 *
 * <p>本转换器只匹配「续期 + 公共客户端（无 client_secret）」的令牌请求，
 * 产出 NONE 认证方式的客户端凭据；其余请求交回内置转换器
 * （授权码流仍走完整 PKCE 校验，机密客户端仍走密钥认证）。
 */
public class PublicClientRefreshAuthenticationConverter implements AuthenticationConverter {

    /** 续期的 grant_type。 */
    private static final String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";

    @Override
    public Authentication convert(HttpServletRequest request) {
        if (!"POST".equalsIgnoreCase(request.getMethod())) {
            return null;
        }
        if (!GRANT_TYPE_REFRESH_TOKEN.equals(request.getParameter("grant_type"))) {
            return null;
        }
        String clientId = request.getParameter("client_id");
        if (!StringUtils.hasText(clientId)) {
            return null;
        }
        if (StringUtils.hasText(request.getParameter("client_secret"))) {
            // 机密客户端走密钥认证通道
            return null;
        }
        Map<String, Object> parameters = new HashMap<>();
        request.getParameterMap().forEach((key, values) -> {
            if (!"client_id".equals(key)) {
                parameters.put(key, values != null && values.length > 0 ? values[0] : null);
            }
        });
        return new OAuth2ClientAuthenticationToken(
                clientId, ClientAuthenticationMethod.NONE, null, parameters);
    }
}
