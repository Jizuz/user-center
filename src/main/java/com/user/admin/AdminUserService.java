package com.user.admin;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.user.service.TokenRevokeService;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 管理面——用户账本操作（spec: user-center-admin）。
 *
 * <p>每个写操作都与审计处于同一事务：审计写不进去 → 变更一并回滚（spec 强制）。
 */
@Service
public class AdminUserService {

    /** 重置口令的字符集（去掉易混字符）。 */
    private static final char[] PASSWORD_ALPHABET =
            "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789".toCharArray();

    /** 重置口令长度。 */
    private static final int PASSWORD_LENGTH = 12;

    private final JdbcTemplate jdbcTemplate;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final TokenRevokeService revokeService;
    private final SecureRandom random = new SecureRandom();

    /**
     * 构造用户管理服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * * @param passwordEncoder 口令编码器
     * @param auditService 审计服务
     * @param revokeService 吊销服务
     */
    public AdminUserService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                            PasswordEncoder passwordEncoder,
                            AuditService auditService,
                            TokenRevokeService revokeService) {
        this.jdbcTemplate = jdbcTemplate;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
        this.revokeService = revokeService;
    }

    /**
     * 用户分页。
     *
     * @param page 页码（从 1 起）
     * @param size 每页条数
     * @param keyword 关键字（手机号 / 姓名）
     * @return 分页数据
     */
    public Map<String, Object> page(int page, int size, String keyword) {
        int safeSize = Math.min(Math.max(size, 1), 200);
        int offset = Math.max(page - 1, 0) * safeSize;
        String like = "%" + (keyword == null ? "" : keyword.trim()) + "%";
        Long total = this.jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE is_delete = 0 "
                        + "AND (mobile LIKE ? OR name LIKE ?)",
                Long.class, like, like);
        List<Map<String, Object>> list = this.jdbcTemplate.queryForList(
                "SELECT id, mobile, name, disabled, must_change_pwd, gmt_create FROM sys_user "
                        + "WHERE is_delete = 0 AND (mobile LIKE ? OR name LIKE ?) "
                        + "ORDER BY id LIMIT ? OFFSET ?",
                like, like, safeSize, offset);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("total", total == null ? 0L : total);
        data.put("list", list);
        return data;
    }

    /**
     * 用户详情。
     *
     * @param id 用户 id
     * @return 用户详情
     */
    public Map<String, Object> detail(long id) {
        List<Map<String, Object>> rows = this.jdbcTemplate.queryForList(
                "SELECT id, mobile, name, disabled, must_change_pwd, gmt_create FROM sys_user "
                        + "WHERE id = ? AND is_delete = 0",
                id);
        if (rows.isEmpty()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "用户不存在");
        }
        Map<String, Object> user = new LinkedHashMap<>(rows.get(0));
        user.put("roles", rolesOf(id));
        return user;
    }

    /**
     * 用户绑定的角色。
     *
     * @param id 用户 id
     * @return 角色列表
     */
    public List<Map<String, Object>> rolesOf(long id) {
        return this.jdbcTemplate.queryForList(
                "SELECT r.id, r.code, r.name FROM sys_role r "
                        + "JOIN sys_user_role ur ON ur.role_id = r.id WHERE ur.user_id = ?",
                id);
    }

    /**
     * 封禁用户（联动强制下线 + 会话销毁）。
     *
     * @param id 用户 id
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void disable(long id, long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        this.jdbcTemplate.update(
                "UPDATE sys_user SET disabled = 1 WHERE id = ? AND is_delete = 0", id);
        this.revokeService.forceLogout(id);
        this.auditService.record(adminUid, "user.disable", "user", String.valueOf(id),
                before, detail(id), traceId, false);
    }

    /**
     * 解禁用户。
     *
     * @param id 用户 id
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void enable(long id, long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        this.jdbcTemplate.update(
                "UPDATE sys_user SET disabled = 0 WHERE id = ? AND is_delete = 0", id);
        this.auditService.record(adminUid, "user.enable", "user", String.valueOf(id),
                before, detail(id), traceId, false);
    }

    /**
     * 强制下线（吊销全部令牌 + 销毁会话）。
     *
     * @param id 用户 id
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void revoke(long id, long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        this.revokeService.forceLogout(id);
        this.auditService.record(adminUid, "user.revoke", "user", String.valueOf(id),
                before, before, traceId, false);
    }

    /**
     * 重置密码（联动强制改密标记 + 强制下线）。
     *
     * @param id 用户 id
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 新口令（仅此一次返回，库中只存哈希）
     */
    @Transactional
    public Map<String, Object> resetPassword(long id, long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        String plain = randomPassword();
        this.jdbcTemplate.update(
                "UPDATE sys_user SET hash_pwd = ?, must_change_pwd = 1 WHERE id = ? "
                        + "AND is_delete = 0",
                this.passwordEncoder.encode(plain), id);
        this.revokeService.forceLogout(id);
        this.auditService.record(adminUid, "user.reset_password", "user", String.valueOf(id),
                before, detail(id), traceId, false);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("mobile", before.get("mobile"));
        data.put("password", plain);
        data.put("must_change_pwd", 1);
        return data;
    }

    /**
     * 绑定 / 解绑角色（整体替换）。
     *
     * @param id 用户 id
     * @param roleIds 角色 id 列表
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void bindRoles(long id, List<Long> roleIds, long adminUid, String traceId) {
        Map<String, Object> before = detail(id);
        List<Long> ids = roleIds == null ? List.of() : roleIds;
        this.jdbcTemplate.update("DELETE FROM sys_user_role WHERE user_id = ?", id);
        for (Long roleId : ids) {
            this.jdbcTemplate.update(
                    "INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?) "
                            + "ON DUPLICATE KEY UPDATE role_id = role_id",
                    id, roleId);
        }
        this.auditService.record(adminUid, "user.roles.update", "user", String.valueOf(id),
                before, detail(id), traceId, false);
    }

    /**
     * 生成随机口令。
     *
     * @return 明文口令
     */
    private String randomPassword() {
        StringBuilder sb = new StringBuilder(PASSWORD_LENGTH);
        for (int i = 0; i < PASSWORD_LENGTH; i++) {
            sb.append(PASSWORD_ALPHABET[this.random.nextInt(PASSWORD_ALPHABET.length)]);
        }
        return sb.toString();
    }

    /**
     * 角色 id 列表去重（保序）。
     *
     * @param roleIds 原始列表
     * @return 去重后的列表
     */
    public static List<Long> distinct(List<Long> roleIds) {
        List<Long> out = new ArrayList<>();
        if (roleIds != null) {
            for (Long id : roleIds) {
                if (id != null && !out.contains(id)) {
                    out.add(id);
                }
            }
        }
        return out;
    }
}
