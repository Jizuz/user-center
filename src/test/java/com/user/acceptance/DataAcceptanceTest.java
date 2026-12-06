package com.user.acceptance;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import com.user.service.SeedService;
import com.user.service.UserMigrationService;
import com.user.support.MySqlTestSupport;

/**
 * 数据面验收（A11 / task 14.4）。
 *
 * <p>断言五件事：
 * <ol>
 *   <li>{@code chatte} 库**无 {@code user} 表**（身份域已迁出）；</li>
 *   <li>{@code user} 库**七表齐备**（身份五表 + 客户端 + 审计）；</li>
 *   <li>**种子完整**（角色 / scope 字典 / 客户端 / 管理员）；</li>
 *   <li>**账号库级隔离**——应用运行账号只读写 {@code user.*}，跨库须走迁移账号；</li>
 *   <li>**uid 连续性**——迁移后 {@code sys_user.id} 等于原 {@code user.id}。</li>
 * </ol>
 */
@SpringBootTest(properties = {
        // 迁移账号（跨库读源表）——应用运行账号按设计只有 user.* 权限
        "user-center.migration.url=jdbc:mysql://127.0.0.1:13306/chatte"
                + "?useUnicode=true&characterEncoding=UTF-8"
                + "&connectionCollation=utf8mb4_unicode_ci&serverTimezone=Asia/Shanghai",
        "user-center.migration.user=uc_admin",
        "user-center.migration.password=admin-pwd"
})
class DataAcceptanceTest extends MySqlTestSupport {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SeedService seedService;

    @Autowired
    private UserMigrationService migrationService;

    /**
     * 切库后 {@code chatte} 库不得再有 {@code user} 表。
     */
    @Test
    @DisplayName("A11：chatte 库无 user 表（身份域已迁出）")
    void chatteDatabaseHasNoUserTable() {
        Integer count = adminJdbcTemplate().queryForObject(
                "SELECT COUNT(*) FROM information_schema.tables "
                        + "WHERE table_schema = 'chatte' AND table_name = 'user'",
                Integer.class);
        assertThat(count)
                .as("切换后 chatte 库不得残留 user 表")
                .isZero();
    }

    /**
     * {@code user} 库七表齐备。
     */
    @Test
    @DisplayName("A11：user 库七表齐备")
    void userDatabaseHasSevenTables() {
        List<String> tables = adminJdbcTemplate().queryForList(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'user'",
                String.class);
        assertThat(tables).contains(
                "sys_user", "sys_role", "sys_scope", "sys_role_scope",
                "sys_user_role", "sys_client", "sys_audit_log");
    }

    /**
     * 种子完整（角色 / scope 字典 / 客户端 / 管理员）。
     */
    @Test
    @DisplayName("A11：种子完整（角色 / scope / 客户端 / 管理员）")
    void seedDataIsComplete() {
        seedService.seed();

        assertThat(jdbcTemplate.queryForList(
                "SELECT code FROM sys_role", String.class))
                .contains(SeedService.ROLE_USER, SeedService.ROLE_KB_ADMIN, SeedService.ROLE_ADMIN);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_scope WHERE enabled = 1", Integer.class))
                .as("scope 字典须有启用条目")
                .isPositive();
        assertThat(jdbcTemplate.queryForList(
                "SELECT client_id FROM sys_client", String.class))
                .contains(SeedService.CLIENT_CHATTE, SeedService.CLIENT_STATION);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT must_change_pwd FROM sys_user WHERE mobile = ?", Integer.class,
                SeedService.ADMIN_MOBILE))
                .as("管理员首登强制改密")
                .isEqualTo(1);
    }

    /**
     * 账号库级隔离：应用运行账号**无权**读 {@code chatte} 库。
     */
    @Test
    @DisplayName("A11：账号库级隔离（应用账号只有 user.* 权限）")
    void appAccountCannotReadChatteDatabase() {
        org.springframework.dao.DataAccessException error = null;
        try {
            jdbcTemplate.queryForList("SELECT id FROM chatte.user");
        } catch (org.springframework.dao.DataAccessException e) {
            error = e;
        }
        assertThat(error)
                .as("应用运行账号不得跨库读 chatte——跨库只走迁移账号")
                .isNotNull();
    }

    /**
     * uid 连续性：迁移后 uid 等于原 id（存量 session / 配额键不失效）。
     */
    @Test
    @DisplayName("A11：uid 连续性（迁移保 id）")
    void uidContinuityIsPreserved() {
        JdbcTemplate admin = adminJdbcTemplate();
        admin.update("DROP TABLE IF EXISTS chatte.user");
        admin.update("CREATE TABLE chatte.user ("
                + "id BIGINT PRIMARY KEY, mobile VARCHAR(20) NOT NULL, "
                + "name VARCHAR(200) DEFAULT '', hash_pwd VARCHAR(200) DEFAULT '', "
                + "disabled INT DEFAULT 0, kb_admin INT DEFAULT 0, is_delete INT DEFAULT 0)");
        try {
            long legacyUid = 13813799501L;
            admin.update("INSERT INTO chatte.user (id, mobile, name, hash_pwd, disabled, "
                    + "kb_admin, is_delete) VALUES (?, '13800099501', '存量用户', 'hash-x', 0, 0, 0)",
                    legacyUid);
            jdbcTemplate.update("DELETE FROM sys_user WHERE mobile = '13800099501'");

            migrationService.migrate();

            Long migratedId = jdbcTemplate.queryForObject(
                    "SELECT id FROM sys_user WHERE mobile = '13800099501'", Long.class);
            assertThat(migratedId)
                    .as("uid 连续性：存量 session 检查点 / Redis 配额键不得失效")
                    .isEqualTo(legacyUid);
        } finally {
            admin.update("DROP TABLE IF EXISTS chatte.user");
        }
    }

    /**
     * 迁移幂等（重复执行不产生重复行）。
     */
    @Test
    @DisplayName("A11：迁移幂等")
    void migrationIsIdempotent() {
        JdbcTemplate admin = adminJdbcTemplate();
        admin.update("DROP TABLE IF EXISTS chatte.user");
        admin.update("CREATE TABLE chatte.user ("
                + "id BIGINT PRIMARY KEY, mobile VARCHAR(20) NOT NULL, "
                + "name VARCHAR(200) DEFAULT '', hash_pwd VARCHAR(200) DEFAULT '', "
                + "disabled INT DEFAULT 0, kb_admin INT DEFAULT 0, is_delete INT DEFAULT 0)");
        try {
            admin.update("INSERT INTO chatte.user (id, mobile, name, hash_pwd, disabled, "
                    + "kb_admin, is_delete) VALUES (900, '13800099502', '存量', 'hash-x', 0, 0, 0)");
            jdbcTemplate.update("DELETE FROM sys_user WHERE mobile = '13800099502'");

            migrationService.migrate();
            migrationService.migrate();

            Map<String, Object> row = jdbcTemplate.queryForMap(
                    "SELECT COUNT(*) AS c FROM sys_user WHERE mobile = '13800099502'");
            assertThat(((Number) row.get("c")).intValue()).isEqualTo(1);
        } finally {
            admin.update("DROP TABLE IF EXISTS chatte.user");
        }
    }
}
