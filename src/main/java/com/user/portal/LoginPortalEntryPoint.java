package com.user.portal;

import java.io.IOException;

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
 * <p>门户提交经网关统一域（与协议端点同域），会话 Cookie 落该域，
 * 保证授权端点读得到自己的会话（SSO 静默授权的前提）。
 */
public class LoginPortalEntryPoint implements AuthenticationEntryPoint {

    /** 登录门户路径。 */
    public static final String PORTAL_LOGIN_PATH = "/portal/login";

    private final RequestCache requestCache;

    /**
     * 构造登录入口点。
     *
     * @param requestCache 请求缓存（保存待续的授权请求）
     */
    public LoginPortalEntryPoint(RequestCache requestCache) {
        this.requestCache = requestCache;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        // 保存原请求——门户登录成功后据此续签（AS 授权端点从请求参数重建回跳地址）
        this.requestCache.saveRequest(request, response);

        String portalUrl = PORTAL_LOGIN_PATH;
        String returnUrl = request.getRequestURL().toString();
        if (returnUrl != null && !returnUrl.isBlank()) {
            portalUrl = PORTAL_LOGIN_PATH + "?return=" + java.net.URLEncoder.encode(
                    returnUrl, java.nio.charset.StandardCharsets.UTF_8);
        }
        response.sendRedirect(portalUrl);
    }

    /**
     * 便捷构造（使用默认的会话级请求缓存）。
     *
     * @return 登录入口点
     */
    public static LoginPortalEntryPoint withDefaultCache() {
        return new LoginPortalEntryPoint(new HttpSessionRequestCache());
    }
}
