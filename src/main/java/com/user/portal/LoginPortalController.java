package com.user.portal;

import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.user.api.ApiResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 统一登录门户（design §6.2；spec: oidc-user-center「登录即注册语义与统一失败口径」）。
 *
 * <p>门户提交走网关统一域（与协议端点同域，design D8）——会话 Cookie 落该域，
 * 保证授权端点读得到自己的会话（SSO 静默授权的前提）。
 *
 * <p>语义从 YiBot 原样迁入：<b>登录即注册</b>、<b>统一失败口径</b>（40105）。
 */
@RestController
public class LoginPortalController {

    private static final Logger log = LoggerFactory.getLogger(LoginPortalController.class);

    private final UserAccountService accountService;
    private final RequestCache requestCache;
    private final SessionAuthenticationStrategy sessionAuthenticationStrategy;
    private final org.springframework.security.web.context.HttpSessionSecurityContextRepository
            securityContextRepository;

    /**
     * 构造门户控制器。
     *
     * @param accountService 账号服务
     * @param requestCache 请求缓存（取待续的授权请求）
     * @param sessionAuthenticationStrategy 会话认证策略（防会话固定）
     * @param securityContextRepository 上下文仓储（会话持久化认证态）
     */
    public LoginPortalController(
            UserAccountService accountService,
            RequestCache requestCache,
            SessionAuthenticationStrategy sessionAuthenticationStrategy,
            org.springframework.security.web.context.HttpSessionSecurityContextRepository
                    securityContextRepository) {
        this.accountService = accountService;
        this.requestCache = requestCache;
        this.sessionAuthenticationStrategy = sessionAuthenticationStrategy;
        this.securityContextRepository = securityContextRepository;
    }

    /**
     * 门户入口——引导至 Station 登录页（门户 UI 在独立仓，本仓只提供提交端点）。
     *
     * @param returnUrl 待续的授权请求地址
     * @return 重定向目标
     */
    @GetMapping(LoginPortalEntryPoint.PORTAL_LOGIN_PATH)
    public String portalPage(@RequestParam(value = "return", required = false) String returnUrl) {
        return "redirect:" + (returnUrl != null && !returnUrl.isBlank()
                ? returnUrl
                : "/portal/login");
    }

    /**
     * 门户登录提交。
     *
     * <p>成功：建立会话并续签挂起的授权请求；失败：统一业务码 40105。
     *
     * @param mobile 登录账号
     * @param password 明文口令
     * @param request 当前请求
     * @param response 当前响应
     * @return 失败时返回业务响应体；成功时返回 {@code null}（走重定向）
     * @throws Exception 重定向失败
     */
    @PostMapping(LoginPortalEntryPoint.PORTAL_LOGIN_PATH)
    public Object login(@RequestParam("mobile") String mobile,
                        @RequestParam("password") String password,
                        HttpServletRequest request,
                        HttpServletResponse response) throws Exception {
        AuthenticatedUser user;
        try {
            user = accountService.authenticateOrRegister(mobile, password);
        } catch (BadCredentialsException e) {
            // 统一失败口径——不区分账号不存在 / 口令错 / 已封禁
            log.info("portal login failed: bizCode={}", e.getBizCode());
            // 显式声明 UTF-8——JSON 响应默认不带 charset，中文提示须避免按 ISO-8859-1 解码
            response.setCharacterEncoding(java.nio.charset.StandardCharsets.UTF_8.name());
            response.setContentType("application/json;charset=UTF-8");
            return ApiResponse.fail(e.getBizCode(), e.getMessage(), request);
        }

        // 会话主体用 uid 字符串——Spring Security 的授权记录以 JSON 持久化（JDBC 授权服务），
        // 主体须是 Jackson 白名单允许的基本类型；角色与 scope 在签发时按 uid 查 RBAC 得出。
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated(
                String.valueOf(user.uid()), null, AuthorityUtils.createAuthorityList("ROLE_USER"));

        // 防会话固定：登录成功后换会话 id
        this.sessionAuthenticationStrategy.onAuthentication(authentication, request, response);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        this.securityContextRepository.saveContext(context, request, response);

        log.info("portal login success: uid={} role={}", user.uid(), user.role());

        SavedRequest savedRequest = this.requestCache.getRequest(request, response);
        if (savedRequest != null) {
            String resumeUrl = savedRequest.getRedirectUrl();
            this.requestCache.removeRequest(request, response);
            if (resumeUrl != null && !resumeUrl.isBlank()) {
                response.sendRedirect(resumeUrl);
                return null;
            }
        }
        response.sendRedirect("/");
        return null;
    }
}
