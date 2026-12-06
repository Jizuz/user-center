package com.user.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import com.user.support.MySqlTestSupport;

/**
 * RBAC scope 计算测试（task 4.3 / 4.4；spec: user-rbac-scope）。
 *
 * <p>模板插值、去重、并集、注入防护。
 */
@SpringBootTest
class RbacScopeServiceTest extends MySqlTestSupport {

    @Autowired
    private RbacScopeService rbacScopeService;

    @Autowired
    private SeedService seedService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    /**
     * 清理用户与角色绑定（保留角色与 scope 字典）。
     */
    @BeforeEach
    void clean() {
        seedService.seed();
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_user WHERE mobile <> 'admin'");
    }

    /**
     * 建一个用户并绑定角色。
     *
     * @param uid 用户 id
     * @param roleCode 角色 code
     */
    private void bindRole(long uid, String roleCode) {
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, roleCode);
        jdbcTemplate.update("INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?)",
                uid, roleId);
    }

    @Test
    @DisplayName("普通用户 scope 与现状 build_user_scopes() 基线逐项一致")
    void userScopeMatchesCurrentBaseline() {
        long uid = 1001L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009001', 'u', 'h', 0)", uid);
        bindRole(uid, SeedService.ROLE_USER);

        assertThat(rbacScopeService.scopesFor(uid)).containsExactlyInAnyOrder(
                "weather:*:read",
                "rights:1001:read",
                "rights:1001:write",
                "store:*:read",
                "kb:*:read");
    }

    @Test
    @DisplayName("{uid} 占位符被替换为该用户的 uid")
    void uidPlaceholderIsInterpolated() {
        long uid = 1002L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009002', 'u', 'h', 0)", uid);
        bindRole(uid, SeedService.ROLE_USER);

        assertThat(rbacScopeService.scopesFor(uid))
                .contains("rights:1002:read", "rights:1002:write")
                .doesNotContain("rights:{uid}:read");
    }

    @Test
    @DisplayName("知识库管理员额外含 kb:*:write")
    void kbAdminHasWriteScope() {
        long uid = 1003L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009003', 'u', 'h', 0)", uid);
        bindRole(uid, SeedService.ROLE_KB_ADMIN);

        assertThat(rbacScopeService.scopesFor(uid))
                .contains("kb:*:write")
                .contains("kb:*:read")
                .contains("rights:1003:read");
    }

    @Test
    @DisplayName("多角色取并集")
    void multipleRolesAreUnioned() {
        long uid = 1004L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009004', 'u', 'h', 0)", uid);
        bindRole(uid, SeedService.ROLE_USER);
        bindRole(uid, SeedService.ROLE_ADMIN);

        assertThat(rbacScopeService.scopesFor(uid))
                .contains("kb:*:read")
                .contains("admin:user:read");
    }

    @Test
    @DisplayName("插值后重复的 scope 被去重")
    void duplicatedScopesAreRemoved() {
        long uid = 1005L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009005', 'u', 'h', 0)", uid);
        // 两个角色的 scope 有重叠（kb_admin 含 user 全集）——插值后须去重
        bindRole(uid, SeedService.ROLE_USER);
        bindRole(uid, SeedService.ROLE_KB_ADMIN);

        assertThat(rbacScopeService.scopesFor(uid))
                .contains("kb:*:read")
                .doesNotHaveDuplicates();
    }

    @Test
    @DisplayName("无角色绑定时 scope 为空")
    void userWithoutRolesHasNoScopes() {
        long uid = 1006L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009006', 'u', 'h', 0)", uid);

        assertThat(rbacScopeService.scopesFor(uid)).isEmpty();
    }

    @Test
    @DisplayName("停用的 scope 模板不参与签发")
    void disabledTemplateIsNotIssued() {
        long uid = 1007L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009007', 'u', 'h', 0)", uid);
        bindRole(uid, SeedService.ROLE_USER);
        jdbcTemplate.update("UPDATE sys_scope SET enabled = 0 WHERE template = 'kb:*:read'");

        assertThat(rbacScopeService.scopesFor(uid))
                .doesNotContain("kb:*:read")
                .contains("weather:*:read");
    }

    @Test
    @DisplayName("已过期的角色绑定不参与签发")
    void expiredRoleBindingIsNotIssued() {
        long uid = 1008L;
        jdbcTemplate.update(
                "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled) "
                        + "VALUES (?, '13800009008', 'u', 'h', 0)", uid);
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, SeedService.ROLE_USER);
        jdbcTemplate.update(
                "INSERT INTO sys_user_role (user_id, role_id, gmt_expire) "
                        + "VALUES (?, ?, DATE_SUB(NOW(), INTERVAL 1 DAY))", uid, roleId);

        assertThat(rbacScopeService.scopesFor(uid)).isEmpty();
    }

    @Test
    @DisplayName("模板占位符白名单：仅允许 {uid}，其余一律拒绝")
    void onlyUidPlaceholderIsAllowed() {
        assertThat(rbacScopeService.validateTemplate("rights:{uid}:read")).isEqualTo("rights:{uid}:read");
        assertThat(rbacScopeService.validateTemplate("weather:*:read")).isEqualTo("weather:*:read");

        assertThatThrownBy(() -> rbacScopeService.validateTemplate("rights:{tenant}:read"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> rbacScopeService.validateTemplate("rights:{uid}:{role}:read"))
                .isInstanceOf(IllegalArgumentException.class);
        // 未闭合的花括号同样视为非法占位符
        assertThatThrownBy(() -> rbacScopeService.validateTemplate("rights:{uid"))
                .isInstanceOf(IllegalArgumentException.class);
        // 只含 {uid} 的模板放行（占位符身份之外不额外设限）
        assertThat(rbacScopeService.validateTemplate("rights:{uid}:read"))
                .isEqualTo("rights:{uid}:read");
    }
}
