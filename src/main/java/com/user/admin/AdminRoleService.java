package com.user.admin;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 管理面——角色与角色-scope 绑定操作（spec: user-center-admin）。
 *
 * <p><b>内置角色保护</b>：{@code sys_role.builtin=1} 的角色（user / admin）
 * 本身不可删除，但其 scope 绑定可编辑。
 */
@Service
public class AdminRoleService {

    private final JdbcTemplate jdbcTemplate;
    private final AuditService auditService;

    /**
     * 构造角色服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * @param auditService 审计服务
     */
    public AdminRoleService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                            AuditService auditService) {
        this.jdbcTemplate = jdbcTemplate;
        this.auditService = auditService;
    }

    /**
     * 角色列表。
     *
     * @return 列表
     */
    public List<Map<String, Object>> list() {
        return this.jdbcTemplate.queryForList(
                "SELECT id, code, name, description, builtin FROM sys_role ORDER BY id");
    }

    /**
     * 角色详情（含 scope 绑定）。
     *
     * @param id 角色 id
     * @return 详情
     */
    public Map<String, Object> detail(long id) {
        List<Map<String, Object>> rows = this.jdbcTemplate.queryForList(
                "SELECT id, code, name, description, builtin FROM sys_role WHERE id = ?", id);
        if (rows.isEmpty()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "角色不存在");
        }
        Map<String, Object> role = new LinkedHashMap<>(rows.get(0));
        role.put("scopes", this.jdbcTemplate.queryForList(
                "SELECT s.id, s.template FROM sys_scope s "
                        + "JOIN sys_role_scope rs ON rs.scope_id = s.id WHERE rs.role_id = ?",
                id));
        return role;
    }

    /**
     * 新增角色。
     *
     * @param code 角色 code
     * @param name 角色名
     * @param description 描述
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 新增结果
     */
    @Transactional
    public Map<String, Object> create(String code, String name, String description,
                                      long adminUid, String traceId) {
        requireCode(code);
        this.jdbcTemplate.update(
                "INSERT INTO sys_role (code, name, description, builtin) VALUES (?, ?, ?, 0)",
                code.trim(), name == null ? code.trim() : name,
                description == null ? "" : description);
        Long id = this.jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, code.trim());
        Map<String, Object> after = detail(id);
        this.auditService.record(adminUid, "role.create", "role", String.valueOf(id),
                Map.of(), after, traceId, false);
        return after;
    }

    /**
     * 修改角色。
     *
     * @param id 角色 id
     * @param name 角色名
     * @param description 描述
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 修改后详情
     */
    @Transactional
    public Map<String, Object> update(long id, String name, String description,
                                      long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        this.jdbcTemplate.update(
                "UPDATE sys_role SET name = ?, description = ? WHERE id = ?",
                name == null ? before.get("name") : name,
                description == null ? before.get("description") : description, id);
        Map<String, Object> after = detail(id);
        this.auditService.record(adminUid, "role.update", "role", String.valueOf(id),
                before, after, traceId, false);
        return after;
    }

    /**
     * 删除角色——内置角色受保护，一律拒绝。
     *
     * @param id 角色 id
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void delete(long id, long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        if (before.get("builtin") != null
                && ((Number) before.get("builtin")).intValue() != 0) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID,
                    "内置角色不可删除（其 scope 绑定仍可编辑）");
        }
        this.jdbcTemplate.update("DELETE FROM sys_role_scope WHERE role_id = ?", id);
        this.jdbcTemplate.update("DELETE FROM sys_user_role WHERE role_id = ?", id);
        this.jdbcTemplate.update("DELETE FROM sys_role WHERE id = ?", id);
        this.auditService.record(adminUid, "role.delete", "role", String.valueOf(id),
                before, Map.of(), traceId, false);
    }

    /**
     * 覆盖式绑定角色 scope。
     *
     * @param id 角色 id
     * @param scopeIds scope id 列表
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 修改后详情
     */
    @Transactional
    public Map<String, Object> bindScopes(long id, List<Long> scopeIds,
                                          long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        this.jdbcTemplate.update("DELETE FROM sys_role_scope WHERE role_id = ?", id);
        for (Long scopeId : AdminUserService.distinct(scopeIds)) {
            this.jdbcTemplate.update(
                    "INSERT INTO sys_role_scope (role_id, scope_id) VALUES (?, ?) "
                            + "ON DUPLICATE KEY UPDATE scope_id = scope_id",
                    id, scopeId);
        }
        Map<String, Object> after = detail(id);
        this.auditService.record(adminUid, "role.scope.update", "role", String.valueOf(id),
                before, after, traceId, false);
        return after;
    }

    /**
     * 角色 code 非空校验。
     *
     * @param code 角色 code
     */
    private void requireCode(String code) {
        if (code == null || code.isBlank()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "角色 code 不得为空");
        }
    }
}
