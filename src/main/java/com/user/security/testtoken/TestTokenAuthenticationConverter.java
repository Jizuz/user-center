package com.user.security.testtoken;

import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * 测试专用 grant 的请求转换器（task 10.2）。
 *
 * <p>仅当 {@code grant_type} 为测试专用类型时接管；其余请求原样放行给 AS 标准转换器。
 */
public class TestTokenAuthenticationConverter implements AuthenticationConverter {

    @Override
    public Authentication convert(HttpServletRequest request) {
        if (!"POST".equals(request.getMethod())) {
            return null;
        }
        String grantType = request.getParameter(OAuth2ParameterNames.GRANT_TYPE);
        if (!TestTokenGrantType.GRANT_TYPE_VALUE.equals(grantType)) {
            return null;
        }
        String mobile = request.getParameter("mobile");
        if (!StringUtils.hasText(mobile)) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST, "mobile 参数必填", null));
        }
        Set<String> scopes = null;
        String scope = request.getParameter(OAuth2ParameterNames.SCOPE);
        if (StringUtils.hasText(scope)) {
            scopes = new HashSet<>(Arrays.asList(StringUtils.delimitedListToStringArray(scope, " ")));
        }
        Authentication clientPrincipal = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> additional = new LinkedHashMap<>();
        additional.put("mobile", mobile);
        return new TestTokenAuthenticationToken(mobile, scopes, clientPrincipal);
    }
}
