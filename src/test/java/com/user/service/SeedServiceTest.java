package com.user.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import com.user.support.MySqlTestSupport;

/**
 * 种子数据幂等性测试（task 2.2 / 2.3；design §存储设计「种子数据（幂等脚本）」）。
 */
@SpringBootTest
class SeedServiceTest extends MySqlTestSupport {

    @Autowired
    private SeedService seedService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    /**
     * 每个用例前清空种子相关表——保证幂等断言从已知起点出发。
     */
    @BeforeEach
    void clean() {
        jdbcTemplate.update("DELETE FROM sys_role_scope");
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_client");
        jdbcTemplate.update("DELETE FROM sys_role");
        jdbcTemplate.update("DELETE FROM sys_scope");
        jdbcTemplate.update("DELETE FROM sys_user");
    }

    @Test
    @DisplayName("种子写入三个角色（含内置 user / admin）")
    void seedCreatesThreeRoles() {
        seedService.seed();

        List<String> codes = jdbcTemplate.queryForList(
                "SELECT code FROM sys_role ORDER BY code", String.class);

        assertThat(codes).containsExactly("admin", "kb_admin", "user");
    }

    @Test
    @DisplayName("种子把 SPA 客户端登记为公共客户端（client_secret 空——密钥不进前端产物）")
    void seededSpaClientsArePublic() {
        seedService.seed();

        List<String> secrets = jdbcTemplate.queryForList(
                "SELECT client_secret FROM sys_client WHERE client_id IN ('chatte','station')",
                String.class);

        assertThat(secrets)
                .as("前端仓托管的 SPA 客户端一律公共客户端（密钥不得下发到浏览器）")
                .hasSize(2)
                .allMatch(secret -> secret == null || secret.isEmpty());
    }

    @Test
    @DisplayName("普通用户角色的 scope 与现状 build_user_scopes() 基线逐项一致")
    void userRoleScopeMatchesCurrentBaseline() {
        seedService.seed();

        List<String> templates = jdbcTemplate.queryForList(
                "SELECT s.template FROM sys_scope s JOIN sys_role_scope rs ON rs.scope_id = s.id "
                        + "JOIN sys_role r ON r.id = rs.role_id WHERE r.code = 'user' ORDER BY s.template",
                String.class);

        assertThat(templates).containsExactlyInAnyOrder(
                "weather:*:read",
                "rights:{uid}:read",
                "rights:{uid}:write",
                "store:*:read",
                "kb:*:read");
    }

    @Test
    @DisplayName("知识库管理员 = 普通用户全集 + kb:*:write")
    void kbAdminRoleExtendsUserRole() {
        seedService.seed();

        List<String> templates = jdbcTemplate.queryForList(
                "SELECT s.template FROM sys_scope s JOIN sys_role_scope rs ON rs.scope_id = s.id "
                        + "JOIN sys_role r ON r.id = rs.role_id WHERE r.code = 'kb_admin' "
                        + "ORDER BY s.template",
                String.class);

        assertThat(templates).containsExactlyInAnyOrder(
                "weather:*:read",
                "rights:{uid}:read",
                "rights:{uid}:write",
                "store:*:read",
                "kb:*:read",
                "kb:*:write");
    }

    @Test
    @DisplayName("管理员角色持有 admin:* 一组 scope")
    void adminRoleHasAdminScopes() {
        seedService.seed();

        List<String> templates = jdbcTemplate.queryForList(
                "SELECT s.template FROM sys_scope s JOIN sys_role_scope rs ON rs.scope_id = s.id "
                        + "JOIN sys_role r ON r.id = rs.role_id WHERE r.code = 'admin' "
                        + "ORDER BY s.template",
                String.class);

        assertThat(templates).containsExactlyInAnyOrder(
                "admin:user:read",
                "admin:user:write",
                "admin:role:write",
                "admin:scope:write",
                "admin:client:write",
                "admin:audit:read");
    }

    @Test
    @DisplayName("内置角色受 builtin 标记保护（不可删）")
    void builtinRolesAreMarked() {
        seedService.seed();

        List<String> builtin = jdbcTemplate.queryForList(
                "SELECT code FROM sys_role WHERE builtin = 1 ORDER BY code", String.class);

        assertThat(builtin).containsExactly("admin", "user");
    }

    @Test
    @DisplayName("客户端登记 redirect 精确白名单且强制 PKCE")
    void clientsAreRegisteredWithExactRedirectUris() {
        seedService.seed();

        String chatte = jdbcTemplate.queryForObject(
                "SELECT redirect_uris FROM sys_client WHERE client_id = 'chatte'", String.class);
        String station = jdbcTemplate.queryForObject(
                "SELECT redirect_uris FROM sys_client WHERE client_id = 'station'", String.class);
        Integer pkce = jdbcTemplate.queryForObject(
                "SELECT require_pkce FROM sys_client WHERE client_id = 'chatte'", Integer.class);

        assertThat(chatte).contains("http://localhost:5173/callback").doesNotContain("*");
        assertThat(station).contains("http://localhost:5174/callback").doesNotContain("*");
        assertThat(pkce).isEqualTo(1);
    }

    @Test
    @DisplayName("预置管理员首登强制改密（must_change_pwd=1）")
    void adminUserMustChangePassword() {
        seedService.seed();

        Integer mustChange = jdbcTemplate.queryForObject(
                "SELECT must_change_pwd FROM sys_user WHERE mobile = 'admin'", Integer.class);
        Integer disabled = jdbcTemplate.queryForObject(
                "SELECT disabled FROM sys_user WHERE mobile = 'admin'", Integer.class);

        assertThat(mustChange).isEqualTo(1);
        assertThat(disabled).isZero();
    }

    @Test
    @DisplayName("管理员账号绑定 admin 角色")
    void adminUserIsBoundToAdminRole() {
        seedService.seed();

        String code = jdbcTemplate.queryForObject(
                "SELECT r.code FROM sys_role r JOIN sys_user_role ur ON ur.role_id = r.id "
                        + "JOIN sys_user u ON u.id = ur.user_id WHERE u.mobile = 'admin'",
                String.class);

        assertThat(code).isEqualTo("admin");
    }

    @Test
    @DisplayName("种子幂等：重复执行结果一致（不产生重复行）")
    void seedIsIdempotent() {
        seedService.seed();
        seedService.seed();
        seedService.seed();

        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sys_role", Integer.class))
                .isEqualTo(3);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sys_scope", Integer.class))
                .isEqualTo(12);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sys_client", Integer.class))
                .isEqualTo(2);
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sys_user", Integer.class))
                .isEqualTo(1);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_role_scope rs JOIN sys_role r ON r.id = rs.role_id "
                        + "WHERE r.code = 'user'", Integer.class))
                .isEqualTo(5);
    }
}
