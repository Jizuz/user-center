package com.user.portal;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.net.URLEncoder;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;

/**
 * AS 登录入口点（design §6.2；design D8）。
 *
 * <p>未认证访问授权端点时：把原请求存入会话（{@link RequestCache}），
 * 再引导至**统一登录门户**——AS 登录入口唯一，无密码直连通道。
 *
 * <p>门户 UI 可外置（{@code user-center.portal-ui-url}）：配置后直接引导到
 * 前端仓托管的登录页（Station 的 {@code /login}）；未配置则引导到 AS 自己的
 * 门户入口 {@code /portal/login}（内置登录表单兜底）。
 *
 * <p>门户提交经网关统一域（与协议端点同域），会话 Cookie 落该域，
 * 保证授权端点读得到自己的会话（SSO 静默授权的前提）。
 */
public class LoginPortalEntryPoint implements AuthenticationEntryPoint {

    /** 登录门户路径。 */
    public static final String PORTAL_LOGIN_PATH = "/portal/login";

    private final RequestCache requestCache;

    /** 门户 UI 地址（前端仓托管的登录页；空＝用 AS 内置门户）。 */
    private final String portalUiUrl;

    /**
     * 构造门户入口点。
     *
     * @param requestCache 请求缓存（保存待续的授权请求）
     */
    public LoginPortalEntryPoint(RequestCache requestCache) {
        this(requestCache, null);
    }

    /**
     * 构造门户入口点。
     *
     * @param requestCache 请求缓存（保存待续的授权请求）
     * @param portalUiUrl 门户 UI 地址（可空）
     */
    public LoginPortalEntryPoint(RequestCache requestCache, String portalUiUrl) {
        this.requestCache = requestCache;
        this.portalUiUrl = portalUiUrl;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        // 保存原请求——门户登录成功后据此续签（AS 授权端点从请求参数重建回跳地址）
        this.requestCache.saveRequest(request, response);

        String returnUrl = request.getRequestURL().toString();
        response.sendRedirect(portalTarget(returnUrl));
    }

    /**
     * 门户目标地址。
     *
     * @param returnUrl 待续的原请求地址
     * @return 重定向目标
     */
    private String portalTarget(String returnUrl) {
        if (this.portalUiUrl != null && !this.portalUiUrl.isBlank()) {
            return PortalTarget.appendReturn(this.portalUiUrl, returnUrl);
        }
        return PORTAL_LOGIN_PATH + "?return="
                + URLEncoder.encode(returnUrl, StandardCharsets.UTF_8);
    }

    /**
     * 便捷构造（使用默认的会话级请求缓存）。
     *
     * @return 门户入口点
     */
    public static LoginPortalEntryPoint withDefaultCache() {
        return withDefaultCache(null);
    }

    /**
     * 便捷构造（使用默认的会话级请求缓存 + 外置门户 UI）。
     *
     * @param portalUiUrl 门户 UI 地址（可空）
     * @return 门户入口点
     */
    public static LoginPortalEntryPoint withDefaultCache(String portalUiUrl) {
        return new LoginPortalEntryPoint(new HttpSessionRequestCache(), portalUiUrl);
    }
}
