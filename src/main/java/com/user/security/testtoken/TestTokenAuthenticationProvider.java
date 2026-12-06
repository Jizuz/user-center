package com.user.security.testtoken;

import java.security.Principal;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication
        .OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication
        .OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context
        .AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.util.Assert;

import com.user.service.RbacScopeService;

/**
 * 测试专用 grant 的认证提供者（task 10.2）。
 *
 * <p>为**已存在的用户**签发 access / refresh 令牌——不建号、不改口令、不碰业务数据；
 * 仅在 {@code test} profile 下注册（生产 profile 无此 bean）。
 *
 * <p>scopes 一律取自用户 RBAC（design D3）——与授权码流程同一口径。
 */
public class TestTokenAuthenticationProvider
        implements org.springframework.security.authentication.AuthenticationProvider {

    private final OAuth2AuthorizationService authorizationService;
    private final OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator;
    private final RbacScopeService rbacScopeService;
    private final JdbcTemplate jdbcTemplate;

    /**
     * 构造提供者。
     *
     * @param authorizationService 授权服务
     * @param tokenGenerator 令牌生成器
     * @param rbacScopeService RBAC scope 服务
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     */
    public TestTokenAuthenticationProvider(
            OAuth2AuthorizationService authorizationService,
            OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator,
            RbacScopeService rbacScopeService,
            @Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate) {
        Assert.notNull(authorizationService, "authorizationService cannot be null");
        Assert.notNull(tokenGenerator, "tokenGenerator cannot be null");
        Assert.notNull(rbacScopeService, "rbacScopeService cannot be null");
        Assert.notNull(jdbcTemplate, "jdbcTemplate cannot be null");
        this.authorizationService = authorizationService;
        this.tokenGenerator = tokenGenerator;
        this.rbacScopeService = rbacScopeService;
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        TestTokenAuthenticationToken testAuthentication =
                (TestTokenAuthenticationToken) authentication;
        OAuth2ClientAuthenticationToken clientPrincipal =
                (OAuth2ClientAuthenticationToken) testAuthentication.getPrincipal();
        RegisteredClient registeredClient = clientPrincipal.getRegisteredClient();

        if (!registeredClient.getAuthorizationGrantTypes()
                .contains(TestTokenGrantType.GRANT_TYPE)) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }

        UserTarget target = resolveTarget(testAuthentication.getMobile());
        if (target == null) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST, "用户不存在", null));
        }

        // scopes 一律取自用户 RBAC（客户端申请不参与签发）
        Set<String> authorizedScopes = new LinkedHashSet<>(this.rbacScopeService.scopesFor(target.uid()));

        Authentication principal = UsernamePasswordAuthenticationToken.authenticated(
                String.valueOf(target.uid()), null,
                AuthorityUtils.createAuthorityList("ROLE_" + target.role()));

        OAuth2TokenContext accessContext = DefaultOAuth2TokenContext.builder()
                .registeredClient(registeredClient)
                .principal(principal)
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorizedScopes(authorizedScopes)
                .authorizationGrantType(TestTokenGrantType.GRANT_TYPE)
                .authorizationGrant(testAuthentication)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .build();
        OAuth2Token generatedAccessToken = this.tokenGenerator.generate(accessContext);
        if (generatedAccessToken == null) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    OAuth2ErrorCodes.SERVER_ERROR, "访问令牌生成失败", null));
        }
        // 生成器产出的是 Jwt（自包含）——按 AS 标准做法包装为 OAuth2AccessToken
        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                generatedAccessToken.getTokenValue(),
                generatedAccessToken.getIssuedAt(),
                generatedAccessToken.getExpiresAt(),
                authorizedScopes);

        OAuth2TokenContext refreshContext = DefaultOAuth2TokenContext.builder()
                .registeredClient(registeredClient)
                .principal(principal)
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorizedScopes(authorizedScopes)
                .authorizationGrantType(TestTokenGrantType.GRANT_TYPE)
                .authorizationGrant(testAuthentication)
                .tokenType(OAuth2TokenType.REFRESH_TOKEN)
                .build();
        OAuth2Token generatedRefreshToken = this.tokenGenerator.generate(refreshContext);
        OAuth2RefreshToken refreshToken = generatedRefreshToken instanceof OAuth2RefreshToken token
                ? token : null;

        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(registeredClient)
                .principalName(String.valueOf(target.uid()))
                .authorizationGrantType(TestTokenGrantType.GRANT_TYPE)
                .authorizedScopes(authorizedScopes)
                .attribute(Principal.class.getName(), principal)
                .attribute("uid", target.uid())
                .attribute("mobile", target.mobile())
                .attribute("role", target.role())
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
        this.authorizationService.save(authorization);

        return new OAuth2AccessTokenAuthenticationToken(
                registeredClient, clientPrincipal, accessToken, refreshToken, Map.of());
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return TestTokenAuthenticationToken.class.isAssignableFrom(authentication);
    }

    /**
     * 按手机号解析目标用户。
     *
     * @param mobile 手机号
     * @return 目标用户；不存在或已封禁时返回 {@code null}
     */
    private UserTarget resolveTarget(String mobile) {
        List<Map<String, Object>> rows = this.jdbcTemplate.queryForList(
                "SELECT u.id, u.mobile, u.disabled, "
                        + "(SELECT r.code FROM sys_user_role ur "
                        + " JOIN sys_role r ON r.id = ur.role_id "
                        + " WHERE ur.user_id = u.id LIMIT 1) AS role "
                        + "FROM sys_user u WHERE u.mobile = ? AND u.is_delete = 0",
                mobile);
        if (rows.isEmpty()) {
            return null;
        }
        Map<String, Object> row = rows.get(0);
        long uid = ((Number) row.get("id")).longValue();
        boolean disabled = row.get("disabled") != null
                && ((Number) row.get("disabled")).intValue() != 0;
        if (disabled) {
            return null;
        }
        String role = row.get("role") == null ? "user" : String.valueOf(row.get("role"));
        return new UserTarget(uid, String.valueOf(row.get("mobile")), role);
    }

    /**
     * 目标用户。
     *
     * @param uid 用户 id
     * @param mobile 手机号
     * @param role 角色
     */
    private record UserTarget(long uid, String mobile, String role) {
    }
}
