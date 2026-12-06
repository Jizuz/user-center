package com.user.admin;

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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 管理面——scope 字典接口（spec: user-center-admin「高危变更需二次确认」）。
 *
 * <p>增删改一律要求 {@code confirm=true} 二次确认，且审计标记 {@code high_risk}。
 */
@RestController
@RequestMapping("/admin/scope")
public class AdminScopeController {

    private final AdminScopeService scopeService;

    /**
     * 构造 scope 字典控制器。
     *
     * @param scopeService scope 字典服务
     */
    public AdminScopeController(AdminScopeService scopeService) {
        this.scopeService = scopeService;
    }

    /**
     * scope 字典列表。
     *
     * @param keyword 关键字
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_admin:scope:write')")
    public Map<String, Object> list(@RequestParam(required = false) String keyword,
                                    HttpServletRequest request) {
        return ApiResponse.ok(this.scopeService.list(keyword), request);
    }

    /**
     * 新增 scope 模板（高危·需二次确认）。
     *
     * @param body 请求体
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_admin:scope:write')")
    public Map<String, Object> create(@RequestBody ScopeBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        return ApiResponse.ok(this.scopeService.create(body.template(), body.description(),
                body.isHighRisk(), body.isConfirmed(), adminUid(jwt), ApiResponse.traceId(request)),
                request);
    }

    /**
     * 修改 scope 模板（高危·需二次确认）。
     *
     * @param id scope id
     * @param body 请求体
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_admin:scope:write')")
    public Map<String, Object> update(@PathVariable long id,
                                      @RequestBody ScopeBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        return ApiResponse.ok(this.scopeService.update(id, body.template(), body.description(),
                body.isEnabled(), body.isConfirmed(), adminUid(jwt), ApiResponse.traceId(request)),
                request);
    }

    /**
     * 删除 scope 模板（高危·需二次确认）。
     *
     * @param id scope id
     * @param confirm 是否二次确认
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @DeleteMapping("/{id}")
    @PreAuthorize("hasAuthority('SCOPE_admin:scope:write')")
    public Map<String, Object> delete(@PathVariable long id,
                                      @RequestParam(defaultValue = "false") boolean confirm,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        this.scopeService.delete(id, confirm, adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("id", id, "deleted", 1), request);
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
     * scope 字典请求体。
     *
     * @param template 模板
     * @param description 描述
     * @param highRisk 是否高危模板
     * @param enabled 是否启用
     * @param confirm 是否二次确认
     */
    public record ScopeBody(String template, String description, Boolean highRisk,
                            Boolean enabled, Boolean confirm) {
        /**
         * 是否高危模板。
         *
         * @return 高危标记
         */
        public boolean isHighRisk() {
            return Boolean.TRUE.equals(highRisk);
        }

        /**
         * 是否启用（缺省为启用）。
         *
         * @return 启用标记
         */
        public boolean isEnabled() {
            return enabled == null || enabled;
        }

        /**
         * 是否二次确认。
         *
         * @return 确认标记
         */
        public boolean isConfirmed() {
            return Boolean.TRUE.equals(confirm);
        }
    }
}
