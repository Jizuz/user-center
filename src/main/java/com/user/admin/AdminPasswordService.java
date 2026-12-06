package com.user.admin;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 管理面——管理员改密（spec: user-center-admin「管理员首登强制改密」）。
 *
 * <p>首登强制改密与日常改密同走此口；改密成功即清除
 * {@code sys_user.must_change_pwd} 标记——<b>服务端</b>据此放行管理写操作，
 * 不依赖前端引导。
 */
@Service
public class AdminPasswordService {

    /** 新口令最小长度。 */
    private static final int MIN_PASSWORD_LENGTH = 8;

    private final JdbcTemplate jdbcTemplate;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;

    /**
     * 构造改密服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * @param passwordEncoder 口令编码器
     * @param auditService 审计服务
     */
    public AdminPasswordService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                                PasswordEncoder passwordEncoder,
                                AuditService auditService) {
        this.jdbcTemplate = jdbcTemplate;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
    }

    /**
     * 改密（校验原口令 → 写入新哈希 → 清除强制改密标记 → 审计）。
     *
     * @param uid 用户 id
     * @param oldPassword 原口令
     * @param newPassword 新口令
     * @param traceId 链路标识
     */
    @Transactional
    public void change(long uid, String oldPassword, String newPassword, String traceId) {
        if (newPassword == null || newPassword.length() < MIN_PASSWORD_LENGTH) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID,
                    "新口令长度不得小于 " + MIN_PASSWORD_LENGTH);
        }
        List<Map<String, Object>> rows = this.jdbcTemplate.queryForList(
                "SELECT id, hash_pwd, must_change_pwd FROM sys_user WHERE id = ? AND is_delete = 0",
                uid);
        if (rows.isEmpty()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "用户不存在");
        }
        Map<String, Object> before = new LinkedHashMap<>(rows.get(0));
        String hash = (String) before.get("hash_pwd");
        if (hash == null || !this.passwordEncoder.matches(oldPassword == null ? "" : oldPassword, hash)) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "原口令错误");
        }
        this.jdbcTemplate.update(
                "UPDATE sys_user SET hash_pwd = ?, must_change_pwd = 0 WHERE id = ?",
                this.passwordEncoder.encode(newPassword), uid);
        this.auditService.record(uid, "password.change", "user", String.valueOf(uid),
                Map.of("must_change_pwd", before.get("must_change_pwd")),
                Map.of("must_change_pwd", 0), traceId, false);
    }
}
