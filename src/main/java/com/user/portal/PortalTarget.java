package com.user.portal;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;

/**
 * 门户跳转目标工具（design §6.2 / D8）。
 *
 * <p>两件事：
 * <ul>
 *   <li><b>回跳地址拼接</b>：门户 UI 与 AS 门户入口都带 {@code return} 参数；</li>
 *   <li><b>开放重定向防护</b>：{@code return} 只允许**同源**地址——
 *       否则一律视为不可信（钓鱼跳板），不予跳转。</li>
 * </ul>
 */
final class PortalTarget {

    /** 工具类不实例化。 */
    private PortalTarget() {
    }

    /**
     * 拼接回跳参数。
     *
     * @param base 基础地址
     * @param returnUrl 回跳地址（可空）
     * @return 带 {@code return} 参数的地址
     */
    static String appendReturn(String base, String returnUrl) {
        if (returnUrl == null || returnUrl.isBlank()) {
            return base;
        }
        String encoded = URLEncoder.encode(returnUrl, StandardCharsets.UTF_8);
        return base + (base.contains("?") ? "&" : "?") + "return=" + encoded;
    }

    /**
     * 取**同源**的回跳地址；不同源（或非法地址）返回 {@code null}。
     *
     * @param candidate 候选回跳地址
     * @param request 当前请求（用于取本域）
     * @return 同源回跳地址；不可信则 {@code null}
     */
    static String sameOriginOrNull(String candidate, HttpServletRequest request) {
        if (candidate == null || candidate.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(candidate);
            if (!uri.isAbsolute() || uri.getHost() == null) {
                // 相对地址：同源
                return candidate;
            }
            String requestHost = request.getServerName();
            int requestPort = request.getServerPort();
            int candidatePort = uri.getPort() < 0
                    ? ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80)
                    : uri.getPort();
            boolean sameHost = requestHost != null
                    && requestHost.equalsIgnoreCase(uri.getHost());
            boolean samePort = requestPort == candidatePort;
            return sameHost && samePort ? candidate : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * HTML 转义（内置登录表单回填回跳地址用）。
     *
     * @param raw 原始文本
     * @return 转义后的文本
     */
    static String escapeHtml(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
