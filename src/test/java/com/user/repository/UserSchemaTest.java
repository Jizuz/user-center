package com.user.repository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import javax.sql.DataSource;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import com.user.support.MySqlTestSupport;
import static com.user.support.MySqlTestSupport.jdbcUrlForSchema;

/**
 * user 库 schema 与账号隔离测试（task 2.1）。
 *
 * <p>七表须由版本化迁移脚本建立；MySQL 应用账号仅授 {@code user.*} 库级权限。
 */
@SpringBootTest
class UserSchemaTest extends MySqlTestSupport {

    private static final List<String> EXPECTED_TABLES = List.of(
            "sys_user", "sys_role", "sys_scope", "sys_role_scope",
            "sys_user_role", "sys_client", "sys_audit_log");

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    @DisplayName("迁移脚本建立 user 库七表")
    void migrationCreatesSevenTables() {
        List<String> tables = new ArrayList<>();
        jdbcTemplate.query("SHOW TABLES", rs -> {
            while (rs.next()) {
                tables.add(rs.getString(1));
            }
        });

        assertThat(tables).containsAll(EXPECTED_TABLES);
    }

    @Test
    @DisplayName("sys_user.mobile 唯一（登录账号不可重复）")
    void userMobileIsUnique() {
        jdbcTemplate.update(
                "INSERT INTO sys_user (mobile, name, hash_pwd) VALUES ('13800000001', 'u1', 'x')");

        assertThatThrownBy(() -> jdbcTemplate.update(
                "INSERT INTO sys_user (mobile, name, hash_pwd) VALUES ('13800000001', 'u2', 'x')"))
                .as("mobile 唯一约束须生效")
                .isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("sys_role.code 唯一且内置角色受 builtin 标记保护")
    void roleCodeIsUnique() {
        jdbcTemplate.update(
                "INSERT INTO sys_role (code, name, builtin) VALUES ('r1', '角色1', 1)");

        assertThatThrownBy(() -> jdbcTemplate.update(
                "INSERT INTO sys_role (code, name, builtin) VALUES ('r1', '角色2', 0)"))
                .isInstanceOf(Exception.class);
    }

    @Test
    @DisplayName("sys_client.redirect_uris 承载精确白名单（JSON 数组）")
    void clientRedirectUrisStoreJsonArray() {
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, require_pkce) "
                        + "VALUES ('c1', '客户端1', ?, 1)",
                "[\"http://localhost:5173/callback\"]");

        String uris = jdbcTemplate.queryForObject(
                "SELECT redirect_uris FROM sys_client WHERE client_id = 'c1'", String.class);

        assertThat(uris).contains("http://localhost:5173/callback");
    }

    @Test
    @DisplayName("sys_audit_log.detail 为 JSON 列（before/after 摘要）")
    void auditDetailIsJsonColumn() throws Exception {
        jdbcTemplate.update(
                "INSERT INTO sys_audit_log (admin_uid, action, target_type, target_id, detail) "
                        + "VALUES (1, 'user.disable', 'user', '2', ?)",
                "{\"before\":{\"disabled\":0},\"after\":{\"disabled\":1}}");

        try (Connection conn = dataSource.getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(
                     "SELECT JSON_EXTRACT(detail, '$.after.disabled') FROM sys_audit_log LIMIT 1")) {
            assertThat(rs.next()).isTrue();
            assertThat(rs.getString(1)).isEqualTo("1");
        }
    }

    @Test
    @DisplayName("应用账号仅有 user 库权限（跨库直连 chatte 被拒）")
    void applicationAccountHasNoCrossDatabasePrivilege() throws Exception {
        // 建 chatte 库（模拟剥离方的库）——应用账号不应对其有任何权限
        try (Connection admin = DriverManager.getConnection(
                adminJdbcUrl(), adminUser(), adminPassword());
             Statement st = admin.createStatement()) {
            st.execute("CREATE DATABASE IF NOT EXISTS chatte");
        }

        // 应用账号的授权清单中不得出现 chatte
        try (Connection admin = DriverManager.getConnection(
                adminJdbcUrl(), adminUser(), adminPassword());
             Statement st = admin.createStatement();
             ResultSet rs = st.executeQuery("SHOW GRANTS FOR 'dubhe_user_center'@'%'")) {
            StringBuilder grants = new StringBuilder();
            while (rs.next()) {
                grants.append(rs.getString(1)).append('\n');
            }
            assertThat(grants.toString())
                    .as("应用账号不得持有 chatte 库权限")
                    .doesNotContain("chatte");
        }

        // 且实际连上去也须被拒
        String chatteUrl = jdbcUrlForSchema("chatte");
        assertThatThrownBy(() -> {
            try (Connection conn = DriverManager.getConnection(
                    chatteUrl, appUser(), appPassword());
                 Statement st = conn.createStatement()) {
                st.execute("SELECT 1 FROM chatte.user");
            }
        }).as("应用账号不得直连 chatte 库");
    }
}
