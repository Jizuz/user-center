package com.user.admin;

import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import com.user.api.ApiResponse;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 管理面——用户账本接口（spec: user-center-admin）。
 *
 * <p>路径与权限需求对齐 design §接口契约「管理接口表」。
 */
@RestController
@RequestMapping("/admin/user")
public class AdminUserController {

    private final AdminUserService userService;

    /**
     * 构造用户管理控制器。
     *
     * @param userService 用户管理服务
     */
    public AdminUserController(AdminUserService userService) {
        this.userService = userService;
    }

    /**
     * 用户分页。
     *
     * @param page 页码
     * @param size 每页条数
     * @param keyword 关键字
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping("/page")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:read')")
    public Map<String, Object> page(@RequestParam(defaultValue = "1") int page,
                                    @RequestParam(defaultValue = "20") int size,
                                    @RequestParam(required = false) String keyword,
                                    HttpServletRequest request) {
        return ApiResponse.ok(this.userService.page(page, size, keyword), request);
    }

    /**
     * 用户详情。
     *
     * @param id 用户 id
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:read')")
    public Map<String, Object> detail(@PathVariable long id, HttpServletRequest request) {
        return ApiResponse.ok(this.userService.detail(id), request);
    }

    /**
     * 封禁用户（联动强制下线 + 会话销毁）。
     *
     * @param id 用户 id
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping("/{id}/disable")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:write')")
    public Map<String, Object> disable(@PathVariable long id,
                                       @AuthenticationPrincipal Jwt jwt,
                                       HttpServletRequest request) {
        this.userService.disable(id, adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("id", id, "disabled", 1), request);
    }

    /**
     * 解禁用户。
     *
     * @param id 用户 id
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping("/{id}/enable")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:write')")
    public Map<String, Object> enable(@PathVariable long id,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        this.userService.enable(id, adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("id", id, "disabled", 0), request);
    }

    /**
     * 强制下线。
     *
     * @param id 用户 id
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping("/{id}/revoke")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:write')")
    public Map<String, Object> revoke(@PathVariable long id,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        this.userService.revoke(id, adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("id", id, "revoked", 1), request);
    }

    /**
     * 重置密码（联动强制改密 + 强制下线）。
     *
     * @param id 用户 id
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应（含一次性新口令）
     */
    @PostMapping("/{id}/reset-password")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:write')")
    public Map<String, Object> resetPassword(@PathVariable long id,
                                             @AuthenticationPrincipal Jwt jwt,
                                             HttpServletRequest request) {
        return ApiResponse.ok(
                this.userService.resetPassword(id, adminUid(jwt), ApiResponse.traceId(request)),
                request);
    }

    /**
     * 绑定 / 解绑角色（整体替换）。
     *
     * @param id 用户 id
     * @param body 请求体（roleIds）
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping("/{id}/roles")
    @PreAuthorize("hasAuthority('SCOPE_admin:user:write')")
    public Map<String, Object> bindRoles(@PathVariable long id,
                                          @RequestBody(required = false) RolesBody body,
                                          @AuthenticationPrincipal Jwt jwt,
                                          HttpServletRequest request) {
        List<Long> roleIds = body == null ? List.of() : body.roleIds();
        this.userService.bindRoles(id, AdminUserService.distinct(roleIds),
                adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(this.userService.detail(id), request);
    }

    /**
     * 调用者 uid（令牌 sub 即 uid 字符串）。
     *
     * @param jwt 调用者令牌
     * @return uid
     */
    private long adminUid(Jwt jwt) {
        return Long.parseLong(jwt.getSubject());
    }

    /**
     * 角色绑定请求体。
     *
     * @param roleIds 角色 id 列表
     */
    public record RolesBody(List<Long> roleIds) {
    }
}
