package com.user.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import com.user.support.MySqlTestSupport;

/**
 * 用户账本迁移测试（task 2.4 / 2.5；design D6）。
 *
 * <p>核心断言：<b>uid 数值平移</b>——存量 session 检查点与 Redis 配额键
 * 依赖 uid 连续，迁移后不得失效。
 */
@SpringBootTest(properties = {
        // 迁移账号（跨库读源表）——应用运行账号按设计只有 user.* 权限
        "user-center.migration.url=jdbc:mysql://127.0.0.1:13306/chatte"
                + "?useUnicode=true&characterEncoding=UTF-8"
                + "&connectionCollation=utf8mb4_unicode_ci&serverTimezone=Asia/Shanghai",
        "user-center.migration.user=uc_admin",
        "user-center.migration.password=admin-pwd"
})
class UserMigrationServiceTest extends MySqlTestSupport {

    @Autowired
    private UserMigrationService migrationService;

    @Autowired
    private SeedService seedService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    /**
     * 造源表数据 + 清空目标表。
     *
     * <p>源表在剥离方库 {@code chatte}——用管理账号建（应用账号按设计无 chatte 权限）。
     */
    @BeforeEach
    void prepare() {
        seedService.seed();
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_user WHERE mobile <> 'admin'");

        JdbcTemplate admin = adminJdbcTemplate();
        admin.update("DROP TABLE IF EXISTS chatte.user");
        admin.update("CREATE TABLE chatte.user ("
                + "id BIGINT PRIMARY KEY, "
                + "mobile VARCHAR(20) NOT NULL, "
                + "name VARCHAR(200) DEFAULT '', "
                + "hash_pwd VARCHAR(200) DEFAULT '', "
                + "disabled INT DEFAULT 0, "
                + "kb_admin INT DEFAULT 0, "
                + "is_delete INT DEFAULT 0)");
    }

    /**
     * 收尾：源表是迁移夹具——用例结束即删除。
     *
     * <p>切换后的终态是「{@code chatte} 库无 {@code user} 表」：夹具表若残留，
     * 数据验收（A11）就无从断言。
     */
    @org.junit.jupiter.api.AfterEach
    void dropSourceTable() {
        adminJdbcTemplate().update("DROP TABLE IF EXISTS chatte.user");
    }

    private void insertSource(long id, String mobile, String name, int kbAdmin) {
        adminJdbcTemplate().update(
                "INSERT INTO chatte.user (id, mobile, name, hash_pwd, disabled, kb_admin) "
                        + "VALUES (?, ?, ?, 'hash-1', 0, ?)",
                id, mobile, name, kbAdmin);
    }

    @Test
    @DisplayName("迁移把源表每行写入 sys_user")
    void migrationCopiesAllRows() {
        insertSource(101L, "13800000001", "用户一", 0);
        insertSource(102L, "13800000002", "用户二", 0);

        int migrated = migrationService.migrate();

        assertThat(migrated).isEqualTo(2);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile LIKE '1380000%'", Integer.class))
                .isEqualTo(2);
    }

    @Test
    @DisplayName("uid 数值平移：sys_user.id 等于原 user.id")
    void uidIsPreservedNumerically() {
        insertSource(13813799001L, "13813799001", "存量用户", 0);

        migrationService.migrate();

        Long migratedId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = '13813799001'", Long.class);
        assertThat(migratedId)
                .as("uid 连续性：存量 session / Checkpointer / 配额键不得失效")
                .isEqualTo(13813799001L);
    }

    @Test
    @DisplayName("kb_admin=1 绑 kb_admin 角色，否则绑 user 角色")
    void roleBindingFollowsKbAdminFlag() {
        insertSource(201L, "13800000011", "普通用户", 0);
        insertSource(202L, "13800000012", "知识库管理员", 1);

        migrationService.migrate();

        assertThat(roleOf(201L)).isEqualTo(SeedService.ROLE_USER);
        assertThat(roleOf(202L)).isEqualTo(SeedService.ROLE_KB_ADMIN);
    }

    @Test
    @DisplayName("已软删除的用户不迁移")
    void softDeletedUsersAreSkipped() {
        insertSource(301L, "13800000021", "已删除", 0);
        adminJdbcTemplate().update("UPDATE chatte.user SET is_delete = 1 WHERE id = 301");

        migrationService.migrate();

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = '13800000021'", Integer.class))
                .isZero();
    }

    @Test
    @DisplayName("源表 DROP 后：迁出用户仍在 sys_user（uid 平移），会话类表不受影响")
    void sourceTableCanBeDroppedAfterMigration() {
        insertSource(13813799002L, "13800000042", "存量用户", 0);
        // 会话类表造一行——DROP user 表不得波及它
        JdbcTemplate admin = adminJdbcTemplate();
        admin.update("CREATE TABLE IF NOT EXISTS chatte.session ("
                + "id BIGINT PRIMARY KEY AUTO_INCREMENT, "
                + "session_id VARCHAR(64) NOT NULL, "
                + "user_id VARCHAR(64) NOT NULL)");
        admin.update("DELETE FROM chatte.session");
        admin.update("INSERT INTO chatte.session (session_id, user_id) "
                + "VALUES ('sid-keep', '13813799002')");

        migrationService.migrate();
        admin.update("DROP TABLE chatte.user");

        assertThat(tableExists("chatte", "user"))
                .as("源表已 DROP")
                .isFalse();
        Long migratedId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = '13800000042'", Long.class);
        assertThat(migratedId)
                .as("uid 平移：存量 session 检查点 / 配额键不得失效")
                .isEqualTo(13813799002L);
        // chatte 库用管理账号查（应用账号按设计无 chatte.* 权限）
        assertThat(admin.queryForObject(
                "SELECT COUNT(*) FROM chatte.session WHERE session_id = 'sid-keep' "
                        + "AND user_id = '13813799002'", Integer.class))
                .as("会话数据与 user_id 引用不受影响")
                .isEqualTo(1);
    }

    /**
     * 表是否存在。
     *
     * @param schema 库名
     * @param table 表名
     * @return 存在则 {@code true}
     */
    private boolean tableExists(String schema, String table) {
        Integer count = adminJdbcTemplate().queryForObject(
                "SELECT COUNT(*) FROM information_schema.tables "
                        + "WHERE table_schema = ? AND table_name = ?",
                Integer.class, schema, table);
        return count != null && count > 0;
    }

    @Test
    @DisplayName("迁移幂等：重复执行不产生重复行")
    void migrationIsIdempotent() {
        insertSource(401L, "13800000031", "用户", 0);

        migrationService.migrate();
        migrationService.migrate();

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = '13800000031'", Integer.class))
                .isEqualTo(1);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user_role ur JOIN sys_user u ON u.id = ur.user_id "
                        + "WHERE u.mobile = '13800000031'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    @DisplayName("迁移只搬运哈希，不搬运明文密码列（CR 红线）")
    void plaintextPasswordColumnIsNotMigrated() {
        insertSource(501L, "13800000041", "用户", 0);

        migrationService.migrate();

        // 目标表无 password 列——明文无处可存
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.columns "
                        + "WHERE table_schema = 'user' AND table_name = 'sys_user' "
                        + "AND column_name = 'password'", Integer.class))
                .isZero();
        assertThat(jdbcTemplate.queryForObject(
                "SELECT hash_pwd FROM sys_user WHERE mobile = '13800000041'", String.class))
                .isEqualTo("hash-1");
    }

    /**
     * 取用户绑定的角色 code。
     *
     * @param uid 用户 id
     * @return 角色 code
     */
    private String roleOf(long uid) {
        return jdbcTemplate.queryForObject(
                "SELECT r.code FROM sys_role r JOIN sys_user_role ur ON ur.role_id = r.id "
                        + "WHERE ur.user_id = ?", String.class, uid);
    }
}
