package com.user.security;

import java.util.List;

import com.user.portal.UserAccountService;
import com.user.portal.UserProfile;
import com.user.service.RbacScopeService;

import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/**
 * 令牌定制器（design §4.3）。
 *
 * <p>覆盖两类令牌（Spring Authorization Server 1.3 对二者均回调
 * {@code OAuth2TokenCustomizer<JwtEncodingContext>}，按令牌类型分流）：
 * <ul>
 *   <li><b>access</b>：在标准 claims 之上**原样注入既有声明集合**——
 *       {@code sub}(=uid 字符串) / {@code uid} / {@code mobile} / {@code role} /
 *       {@code scopes}(数组) / {@code type=access}。网关读 {@code sub/exp/scopes}、
 *       YiBot 复核读 {@code type/jti/uid/mobile/role}——**消费契约一字不改**；</li>
 *   <li><b>id_token</b>：注入 {@code name} / {@code preferred_username}(=mobile) /
 *       {@code role}（{@code iss} / {@code sub} / {@code aud} 由 AS 标准装配）。</li>
 * </ul>
 *
 * <p>关键规则：<b>scopes 由用户 RBAC 决定</b>——客户端请求的 scope 仅作
 * {@code openid} 声明用，不参与签发（防客户端伪造扩大授权）。
 */
@Component
public class UserTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    /** id_token 的令牌类型标识（AS 1.3 用 OidcParameterNames.ID_TOKEN）。 */
    private static final String ID_TOKEN = "id_token";

    private final UserAccountService accountService;
    private final RbacScopeService rbacScopeService;

    /**
     * 构造令牌定制器。
     *
     * @param accountService 账号服务
     * @param rbacScopeService RBAC scope 服务
     */
    public UserTokenCustomizer(UserAccountService accountService,
                                RbacScopeService rbacScopeService) {
        this.accountService = accountService;
        this.rbacScopeService = rbacScopeService;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        String tokenType = context.getTokenType() == null
                ? null : context.getTokenType().getValue();
        boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        boolean idToken = ID_TOKEN.equals(tokenType);
        if (!accessToken && !idToken) {
            return;
        }
        // 会话主体即 uid 字符串（见 design D14——授权记录以 JSON 持久化，主体须为基本类型）
        long uid = parseUid(context.getPrincipal().getName());
        if (uid <= 0) {
            return;
        }
        UserProfile profile = accountService.profileOf(uid);
        if (profile == null) {
            return;
        }
        if (idToken) {
            context.getClaims()
                    .claim("name", profile.name())
                    .claim("preferred_username", profile.mobile())
                    .claim("role", profile.role());
            return;
        }

        List<String> scopes = rbacScopeService.scopesFor(uid);
        context.getClaims()
                .subject(String.valueOf(uid))
                // uid 以字符串承载：claims 会随访问令牌存入共享授权库，
                // 数值型 claim 会被 AS 的 Jackson 白名单拒绝（java.lang.Long 不在允许列表）
                .claim("uid", String.valueOf(uid))
                .claim("mobile", profile.mobile())
                // 姓名：前端展示「当前登录人」（与管理面列表同一口径）
                .claim("name", profile.name())
                .claim("role", profile.role())
                // 首登强制改密标记：前端据此强制跳改密页（服务端在管理写操作上兜底拦截）
                .claim("must_change_pwd", profile.mustChangePwd())
                .claim("scopes", scopes)
                .claim("type", "access")
                // 标准 scope 声明与 scopes claim 同源（design §4.3）
                .claim("scope", String.join(" ", scopes));
    }

    /**
     * 解析 uid。
     *
     * @param principalName 会话主体名
     * @return uid；解析不出时返回 {@code -1}
     */
    private static long parseUid(String principalName) {
        if (principalName == null || principalName.isBlank()) {
            return -1L;
        }
        try {
            return Long.parseLong(principalName);
        } catch (NumberFormatException e) {
            return -1L;
        }
    }
}
