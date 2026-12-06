package com.user.admin;

import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import com.user.api.ApiResponse;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 管理面——角色与角色-scope 绑定接口（spec: user-center-admin）。
 */
@RestController
@RequestMapping("/admin/role")
public class AdminRoleController {

    private final AdminRoleService roleService;

    /**
     * 构造角色控制器。
     *
     * @param roleService 角色服务
     */
    public AdminRoleController(AdminRoleService roleService) {
        this.roleService = roleService;
    }

    /**
     * 角色列表。
     *
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_admin:role:write')")
    public Map<String, Object> list(HttpServletRequest request) {
        return ApiResponse.ok(this.roleService.list(), request);
    }

    /**
     * 角色详情。
     *
     * @param id 角色 id
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_admin:role:write')")
    public Map<String, Object> detail(@PathVariable long id, HttpServletRequest request) {
        return ApiResponse.ok(this.roleService.detail(id), request);
    }

    /**
     * 新增角色。
     *
     * @param body 请求体
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_admin:role:write')")
    public Map<String, Object> create(@RequestBody RoleBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        return ApiResponse.ok(this.roleService.create(body.code(), body.name(),
                body.description(), adminUid(jwt), ApiResponse.traceId(request)), request);
    }

    /**
     * 修改角色。
     *
     * @param id 角色 id
     * @param body 请求体
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_admin:role:write')")
    public Map<String, Object> update(@PathVariable long id,
                                      @RequestBody RoleBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        return ApiResponse.ok(this.roleService.update(id, body.name(), body.description(),
                adminUid(jwt), ApiResponse.traceId(request)), request);
    }

    /**
     * 删除角色（内置角色受保护）。
     *
     * @param id 角色 id
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_admin:role:write')")
    public Map<String, Object> delete(@PathVariable long id,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        this.roleService.delete(id, adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("id", id, "deleted", 1), request);
    }

    /**
     * 覆盖式绑定角色 scope。
     *
     * @param id 角色 id
     * @param body 请求体（scopeIds）
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PutMapping("/{id}/scopes")
    @PreAuthorize("hasAuthority('SCOPE_admin:role:write')")
    public Map<String, Object> bindScopes(@PathVariable long id,
                                          @RequestBody(required = false) ScopeIdsBody body,
                                          @AuthenticationPrincipal Jwt jwt,
                                          HttpServletRequest request) {
        List<Long> scopeIds = body == null ? List.of() : body.scopeIds();
        return ApiResponse.ok(this.roleService.bindScopes(id, scopeIds,
                adminUid(jwt), ApiResponse.traceId(request)), request);
    }

    /**
     * 调用者 uid。
     *
     * @param jwt 调用者令牌
     * @return uid
     */
    private long adminUid(Jwt jwt) {
        return Long.parseLong(jwt.getSubject());
    }

    /**
     * 角色请求体。
     *
     * @param code 角色 code
     * @param name 角色名
     * @param description 描述
     */
    public record RoleBody(String code, String name, String description) {
    }

    /**
     * scope 绑定请求体。
     *
     * @param scopeIds scope id 列表
     */
    public record ScopeIdsBody(List<Long> scopeIds) {
    }
}
