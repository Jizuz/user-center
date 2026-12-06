package com.user.admin;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.user.service.RbacScopeService;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 管理面——scope 字典操作（spec: user-center-admin「高危变更需二次确认」）。
 *
 * <p><b>高危</b>：scope 字典的增删改直接决定授权边界，一律要求二次确认
 * （{@code confirm=true}），且审计条目标记 {@code high_risk=1}。
 */
@Service
public class AdminScopeService {

    private final JdbcTemplate jdbcTemplate;
    private final RbacScopeService rbacScopeService;
    private final AuditService auditService;

    /**
     * 构造 scope 字典服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * @param rbacScopeService RBAC scope 服务（模板校验）
     * @param auditService 审计服务
     */
    public AdminScopeService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                             RbacScopeService rbacScopeService,
                             AuditService auditService) {
        this.jdbcTemplate = jdbcTemplate;
        this.rbacScopeService = rbacScopeService;
        this.auditService = auditService;
    }

    /**
     * scope 字典列表。
     *
     * @param keyword 关键字
     * @return 列表
     */
    public List<Map<String, Object>> list(String keyword) {
        String like = "%" + (keyword == null ? "" : keyword.trim()) + "%";
        return this.jdbcTemplate.queryForList(
                "SELECT id, template, description, high_risk, enabled, gmt_create FROM sys_scope "
                        + "WHERE template LIKE ? ORDER BY id",
                like);
    }

    /**
     * 新增 scope 模板（高危）。
     *
     * @param template 模板
     * @param description 描述
     * @param highRisk 是否高危模板
     * @param confirmed 是否已二次确认
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 新增结果
     */
    @Transactional
    public Map<String, Object> create(String template, String description, boolean highRisk,
                                      boolean confirmed, long adminUid, String traceId) {
        requireConfirmed(confirmed);
        String validated = validate(template);
        Map<String, Object> before = Map.of();
        this.jdbcTemplate.update(
                "INSERT INTO sys_scope (template, description, high_risk, enabled) "
                        + "VALUES (?, ?, ?, 1)",
                validated, description == null ? "" : description, highRisk ? 1 : 0);
        Long id = this.jdbcTemplate.queryForObject(
                "SELECT id FROM sys_scope WHERE template = ?", Long.class, validated);
        Map<String, Object> after = detail(id);
        this.auditService.record(adminUid, "scope.create", "scope", String.valueOf(id),
                before, after, traceId, true);
        return after;
    }

    /**
     * 修改 scope 模板（高危）。
     *
     * @param id scope id
     * @param template 新模板
     * @param description 描述
     * @param enabled 是否启用
     * @param confirmed 是否已二次确认
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 修改后详情
     */
    @Transactional
    public Map<String, Object> update(long id, String template, String description,
                                      boolean enabled, boolean confirmed,
                                      long adminUid, String traceId) {
        requireConfirmed(confirmed);
        String validated = validate(template);
        Map<String, Object> before = detail(id);
        this.jdbcTemplate.update(
                "UPDATE sys_scope SET template = ?, description = ?, enabled = ? WHERE id = ?",
                validated, description == null ? "" : description, enabled ? 1 : 0, id);
        Map<String, Object> after = detail(id);
        this.auditService.record(adminUid, "scope.update", "scope", String.valueOf(id),
                before, after, traceId, true);
        return after;
    }

    /**
     * 删除 scope 模板（高危）。
     *
     * @param id scope id
     * @param confirmed 是否已二次确认
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void delete(long id, boolean confirmed, long adminUid, String traceId) {
        requireConfirmed(confirmed);
        Map<String, Object> before = detail(id);
        this.jdbcTemplate.update("DELETE FROM sys_role_scope WHERE scope_id = ?", id);
        this.jdbcTemplate.update("DELETE FROM sys_scope WHERE id = ?", id);
        this.auditService.record(adminUid, "scope.delete", "scope", String.valueOf(id),
                before, Map.of(), traceId, true);
    }

    /**
     * scope 详情。
     *
     * @param id scope id
     * @return 详情
     */
    public Map<String, Object> detail(long id) {
        List<Map<String, Object>> rows = this.jdbcTemplate.queryForList(
                "SELECT id, template, description, high_risk, enabled, gmt_create FROM sys_scope "
                        + "WHERE id = ?",
                id);
        if (rows.isEmpty()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "scope 不存在");
        }
        return new LinkedHashMap<>(rows.get(0));
    }

    /**
     * 二次确认闸门——高危变更未确认即拒绝。
     *
     * @param confirmed 是否已确认
     */
    private void requireConfirmed(boolean confirmed) {
        if (!confirmed) {
            throw new AdminBusinessException(BizCode.HIGH_RISK_UNCONFIRMED,
                    "高危变更须二次确认（confirm=true）");
        }
    }

    /**
     * 模板校验（占位符白名单）。
     *
     * @param template 模板
     * @return 合法模板
     */
    private String validate(String template) {
        try {
            return this.rbacScopeService.validateTemplate(template);
        } catch (IllegalArgumentException e) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, e.getMessage());
        }
    }
}
