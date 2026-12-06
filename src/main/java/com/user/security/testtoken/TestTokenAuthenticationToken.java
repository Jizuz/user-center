package com.user.security.testtoken;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.authentication
        .OAuth2AuthorizationGrantAuthenticationToken;

/**
 * 测试专用 grant 的认证令牌（task 10.2）。
 *
 * <p>携带目标用户标识（手机号）与请求的 scope 集合。
 */
public class TestTokenAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

    private static final long serialVersionUID = 1L;

    /** 目标用户手机号。 */
    private final String mobile;

    /** 请求的 scope 集合（可空——为空则按用户 RBAC 全量签发）。 */
    private final Set<String> scopes;

    /**
     * 构造认证令牌。
     *
     * @param mobile 目标用户手机号
     * @param scopes 请求的 scope 集合
     * @param clientPrincipal 已认证的客户端主体
     */
    public TestTokenAuthenticationToken(String mobile, Set<String> scopes,
                                        Authentication clientPrincipal) {
        super(TestTokenGrantType.GRANT_TYPE, clientPrincipal, Collections.emptyMap());
        this.mobile = mobile;
        this.scopes = scopes == null ? null : new LinkedHashSet<>(scopes);
    }

    /**
     * 目标用户手机号。
     *
     * @return 手机号
     */
    public String getMobile() {
        return this.mobile;
    }

    /**
     * 请求的 scope 集合。
     *
     * @return scope 集合；未指定时为 {@code null}
     */
    public Set<String> getScopes() {
        return this.scopes;
    }
}
