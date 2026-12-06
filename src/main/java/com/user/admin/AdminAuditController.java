package com.user.admin;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import com.user.api.ApiResponse;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 管理面——审计查询接口（spec: user-center-admin「审计可按操作人与时间窗检索」）。
 */
@RestController
@RequestMapping("/admin/audit")
public class AdminAuditController {

    private final AdminAuditService auditService;

    /**
     * 构造审计查询控制器。
     *
     * @param auditService 审计查询服务
     */
    public AdminAuditController(AdminAuditService auditService) {
        this.auditService = auditService;
    }

    /**
     * 审计条目检索。
     *
     * @param adminUid 操作者 uid
     * @param from 起始时间
     * @param to 截止时间
     * @param highRisk 是否只看高危
     * @param page 页码
     * @param size 每页条数
     * @param request 当前请求
     * @return 业务包装响应
     */
    @GetMapping("/page")
    @PreAuthorize("hasAuthority('SCOPE_admin:audit:read')")
    public Map<String, Object> page(@RequestParam(required = false) Long adminUid,
                                    @RequestParam(required = false) String from,
                                    @RequestParam(required = false) String to,
                                    @RequestParam(required = false) Boolean highRisk,
                                    @RequestParam(defaultValue = "1") int page,
                                    @RequestParam(defaultValue = "20") int size,
                                    HttpServletRequest request) {
        return ApiResponse.ok(this.auditService.page(adminUid, from, to, highRisk, page, size),
                request);
    }
}
