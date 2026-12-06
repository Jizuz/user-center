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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 管理面——OIDC 客户端注册接口（spec: user-center-admin「客户端注册受白名单与开关约束」）。
 */
@RestController
@RequestMapping("/admin/client")
public class AdminClientController {

    private final AdminClientService clientService;

    /**
     * 构造客户端控制器。
     *
     * @param clientService 客户端服务
     */
    public AdminClientController(AdminClientService clientService) {
        this.clientService = clientService;
    }

    /**
     * 客户端列表。
     *
     * @param keyword 关键字
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping("/page")
    @PreAuthorize("hasAuthority('SCOPE_admin:client:write')")
    public Map<String, Object> page(@RequestParam(required = false) String keyword,
                                    HttpServletRequest request) {
        return ApiResponse.ok(this.clientService.list(keyword), request);
    }

    /**
     * 客户端详情。
     *
     * @param clientId 客户端标识
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping("/{clientId}")
    @PreAuthorize("hasAuthority('SCOPE_admin:client:write')")
    public Map<String, Object> detail(@PathVariable String clientId, HttpServletRequest request) {
        return ApiResponse.ok(this.clientService.detail(clientId), request);
    }

    /**
     * 注册客户端（高危）。
     *
     * @param body 请求体
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_admin:client:write')")
    public Map<String, Object> create(@RequestBody ClientBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        return ApiResponse.ok(this.clientService.create(body.clientId(), body.clientName(),
                body.redirectUris(), body.postLogoutUris(), body.pkceRequired(),
                body.accessTtlMinutes(), body.refreshTtlDays(), body.isEnabled(),
                adminUid(jwt), ApiResponse.traceId(request)), request);
    }

    /**
     * 修改客户端（高危——回调地址变更）。
     *
     * @param clientId 客户端标识
     * @param body 请求体
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PutMapping("/{clientId}")
    @PreAuthorize("hasAuthority('SCOPE_admin:client:write')")
    public Map<String, Object> update(@PathVariable String clientId,
                                      @RequestBody ClientBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        return ApiResponse.ok(this.clientService.update(clientId, body.clientName(),
                body.redirectUris(), body.postLogoutUris(), body.pkceRequired(), body.isEnabled(),
                adminUid(jwt), ApiResponse.traceId(request)), request);
    }

    /**
     * 删除客户端（高危）。
     *
     * @param clientId 客户端标识
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @DeleteMapping("/{clientId}")
    @PreAuthorize("hasAuthority('SCOPE_admin:client:write')")
    public Map<String, Object> delete(@PathVariable String clientId,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        this.clientService.delete(clientId, adminUid(jwt), ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("client_id", clientId, "deleted", 1), request);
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
     * 客户端请求体。
     *
     * @param clientId 客户端标识
     * @param clientName 名称
     * @param redirectUris 回调白名单
     * @param postLogoutUris 登出回跳白名单
     * @param requirePkce 是否强制 PKCE
     * @param accessTokenTtlMin 访问令牌有效期（分钟）
     * @param refreshTokenTtlDays 刷新令牌有效期（天）
     * @param enabled 是否启用
     */
    public record ClientBody(String clientId, String clientName, List<String> redirectUris,
                             List<String> postLogoutUris, Boolean requirePkce,
                             Integer accessTokenTtlMin, Integer refreshTokenTtlDays,
                             Boolean enabled) {
        /**
         * 是否强制 PKCE（缺省强制）。
         *
         * @return PKCE 标记
         */
        public boolean pkceRequired() {
            return requirePkce == null || requirePkce;
        }

        /**
         * 访问令牌有效期（缺省 30 分钟）。
         *
         * @return 分钟数
         */
        public int accessTtlMinutes() {
            return accessTokenTtlMin == null ? 30 : accessTokenTtlMin;
        }

        /**
         * 刷新令牌有效期（缺省 7 天）。
         *
         * @return 天数
         */
        public int refreshTtlDays() {
            return refreshTokenTtlDays == null ? 7 : refreshTokenTtlDays;
        }

        /**
         * 是否启用（缺省启用）。
         *
         * @return 启用标记
         */
        public boolean isEnabled() {
            return enabled == null || enabled;
        }
    }
}
