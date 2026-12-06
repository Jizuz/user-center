package com.user.admin;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.user.api.ApiResponse;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 首登强制改密拦截（spec: user-center-admin「管理员首登强制改密」）。
 *
 * <p>携带未改密标记（{@code sys_user.must_change_pwd=1}）的管理员发起
 * <b>管理写操作</b>时一律拒绝——<b>拦截发生在服务端</b>，前端引导只是体验，
 * 不是约束。管理读操作放行（前端要据此渲染「请先修改初始口令」）。
 *
 * <p>改密口 {@code POST /admin/password/change} 本身豁免——否则无法完成改密。
 */
@Component
public class MustChangePasswordFilter extends OncePerRequestFilter {

    /** 改密口路径（豁免）。 */
    private static final String CHANGE_PASSWORD_PATH = "/admin/password/change";

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    /**
     * 构造强制改密拦截器。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * @param objectMapper JSON 序列化器
     */
    public MustChangePasswordFilter(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                                    ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (!isAdminWrite(request)) {
            filterChain.doFilter(request, response);
            return;
        }
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            filterChain.doFilter(request, response);
            return;
        }
        long uid = parseUid(authentication.getName());
        if (uid <= 0 || !mustChangePassword(uid)) {
            filterChain.doFilter(request, response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setCharacterEncoding(java.nio.charset.StandardCharsets.UTF_8.name());
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(this.objectMapper.writeValueAsString(
                ApiResponse.fail(BizCode.PASSWORD_CHANGE_REQUIRED,
                        "请先修改初始口令，再执行管理操作", request)));
    }

    /**
     * 是否管理写操作（{@code /admin/**} 的写方法，且非改密口）。
     *
     * @param request 当前请求
     * @return 是写操作则 {@code true}
     */
    private boolean isAdminWrite(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null || !uri.startsWith("/admin/")) {
            return false;
        }
        if (CHANGE_PASSWORD_PATH.equals(uri)) {
            return false;
        }
        String method = request.getMethod();
        return "POST".equals(method) || "PUT".equals(method)
                || "DELETE".equals(method) || "PATCH".equals(method);
    }

    /**
     * 该用户是否仍需强制改密。
     *
     * @param uid 用户 id
     * @return 须改密则 {@code true}
     */
    private boolean mustChangePassword(long uid) {
        Integer flag = this.jdbcTemplate.queryForObject(
                "SELECT must_change_pwd FROM sys_user WHERE id = ? AND is_delete = 0",
                Integer.class, uid);
        return flag != null && flag != 0;
    }

    /**
     * 解析 uid（会话主体名即 uid 字符串）。
     *
     * @param principalName 主体名
     * @return uid；解析不出则 {@code -1}
     */
    private long parseUid(String principalName) {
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
