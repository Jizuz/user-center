package com.user.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * 登出回跳地址白名单守卫（task 5.8；spec: oidc-user-center「登出跳转地址不在白名单被拒绝跳转」）。
 *
 * <p><b>为何需要它</b>：Spring Authorization Server 原生实现在回跳地址不在客户端白名单时
 * 直接抛 {@code invalid_request} 并返回 400——**会话并未销毁**，用户既没登出、也没被回跳。
 * 本方案的规格要求「<b>系统完成登出但拒绝跳转至该地址</b>」，故在此前置一道守卫：
 * <ul>
 *   <li>白名单内 → 交回 AS 标准流程（销毁会话 + 回跳 + 回传 state）；</li>
 *   <li>白名单外 → <b>先销毁会话（登出成立）</b>，再以 {@code invalid_request} 拒绝跳转。</li>
 * </ul>
 *
 * <p>守卫以 AS 的公开扩展点 {@code logoutRequestConverter} 挂载，运行在 AS 默认转换器**之前**。
 *
 * <p><b>归属校验</b>：销毁会话前校验「当前会话的用户」与「id_token 的主体」一致——
 * 否则任何人都能拿伪造的 id_token_hint 踢掉他人会话。
 */
public class PostLogoutRedirectGuard implements AuthenticationConverter {

    private static final Logger log =
            LoggerFactory.getLogger(PostLogoutRedirectGuard.class);

    /** id_token 的令牌类型（AS 按此在授权记录中检索）。 */
    private static final OAuth2TokenType ID_TOKEN_TYPE = new OAuth2TokenType("id_token");

    private final OAuth2AuthorizationService authorizationService;
    private final RegisteredClientRepository registeredClientRepository;

    /**
     * 构造守卫。
     *
     * @param authorizationService 授权服务（按 id_token 检索授权记录）
     * @param registeredClientRepository 客户端仓储（回跳白名单来源）
     */
    public PostLogoutRedirectGuard(OAuth2AuthorizationService authorizationService,
                                   RegisteredClientRepository registeredClientRepository) {
        this.authorizationService = authorizationService;
        this.registeredClientRepository = registeredClientRepository;
    }

    @Override
    public Authentication convert(HttpServletRequest request) {
        String postLogoutRedirectUri = request.getParameter("post_logout_redirect_uri");
        if (!StringUtils.hasText(postLogoutRedirectUri)) {
            // 未带回跳地址——AS 标准流程（销毁会话 + 回默认页）
            return null;
        }

        String idTokenHint = request.getParameter("id_token_hint");
        if (!StringUtils.hasText(idTokenHint)) {
            // 缺 id_token_hint——交回 AS 按标准协议报错
            return null;
        }

        OAuth2Authorization authorization =
                this.authorizationService.findByToken(idTokenHint, ID_TOKEN_TYPE);
        if (authorization == null) {
            // id_token 无效——交回 AS 按标准协议报错（invalid_token）
            return null;
        }

        RegisteredClient client =
                this.registeredClientRepository.findById(authorization.getRegisteredClientId());
        if (client != null && client.getPostLogoutRedirectUris().contains(postLogoutRedirectUri)) {
            // 白名单内——交回 AS 标准流程
            return null;
        }

        // 白名单外：登出照常成立，但拒绝跳转
        completeLogout(request, authorization);
        log.info("logout refused redirect: client={} uri={}",
                authorization.getRegisteredClientId(), postLogoutRedirectUri);
        throw new OAuth2AuthenticationException(new OAuth2Error(
                OAuth2ErrorCodes.INVALID_REQUEST,
                "OpenID Connect 1.0 Logout Request Parameter: post_logout_redirect_uri",
                null));
    }

    /**
     * 完成登出——销毁服务端会话。
     *
     * <p>仅当「当前会话的用户」与「id_token 所属用户」一致时才销毁：
     * 否则持伪造 id_token_hint 的请求可踢掉他人会话。
     *
     * @param request 当前请求
     * @param authorization id_token 对应的授权记录
     */
    private void completeLogout(HttpServletRequest request, OAuth2Authorization authorization) {
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        if (current == null || !current.isAuthenticated()) {
            return;
        }
        String subject = authorization.getPrincipalName();
        if (subject == null || !subject.equals(current.getName())) {
            return;
        }
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
    }
}
