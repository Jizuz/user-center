package com.user.service;

import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 用户账本迁移（task 2.4 / 2.5；design D6「数据迁移保 uid 连续性」）。
 *
 * <p>把剥离方库 {@code chatte.user} 的每一行迁入 {@code user.sys_user}：
 * <ul>
 *   <li><b>id 数值平移</b>——{@code sys_user.id} 保留原 {@code user.id}，
 *       使存量 session 检查点（{@code user-{uid}-{sid}}）与 Redis 配额键
 *       （{@code quota:llm:{uid}:{date}}）不失效；</li>
 *   <li>{@code kb_admin=1} → 绑定 {@code kb_admin} 角色，否则绑定 {@code user} 角色；</li>
 *   <li>幂等：按 {@code mobile} 冲突更新，重复执行结果一致。</li>
 * </ul>
 *
 * <p>历史列 {@code name/full_name/password/id_type/id_number/email} **不迁移**
 * （无生产数据；{@code password} 明文列是 CR 红线）。
 */
@Service
public class UserMigrationService {

    private static final Logger log = LoggerFactory.getLogger(UserMigrationService.class);

    /** 剥离方库名（源表所在库）。 */
    public static final String SOURCE_DATABASE = "chatte";

    /** 源表。 */
    public static final String SOURCE_TABLE = SOURCE_DATABASE + ".user";

    /** 目标库（user 库）——应用运行账号即可。 */
    private final JdbcTemplate jdbcTemplate;

    /** 源库（chatte 库）——须用迁移账号（应用账号按设计无 chatte 权限）。 */
    private final JdbcTemplate migrationJdbcTemplate;

    /**
     * 构造迁移服务。
     *
     * @param jdbcTemplate 目标库 JDBC 模板（应用账号）
     * @param migrationJdbcTemplate 迁移 JDBC 模板（跨库读源表用）
     */
    public UserMigrationService(
            @org.springframework.beans.factory.annotation.Qualifier("jdbcTemplate")
            JdbcTemplate jdbcTemplate,
            @org.springframework.beans.factory.annotation.Qualifier("migrationJdbcTemplate")
            JdbcTemplate migrationJdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
        this.migrationJdbcTemplate = migrationJdbcTemplate;
    }

    /**
     * 执行迁移（幂等）。
     *
     * @return 迁移行数
     */
    @Transactional
    public int migrate() {
        // 读源表走迁移账号——应用运行账号仅有 user.* 权限（design D12）
        List<Map<String, Object>> sourceRows = migrationJdbcTemplate.queryForList(
                "SELECT id, mobile, name, hash_pwd, disabled, kb_admin FROM " + SOURCE_TABLE
                        + " WHERE is_delete = 0");

        int migrated = 0;
        for (Map<String, Object> row : sourceRows) {
            long sourceId = ((Number) row.get("id")).longValue();
            String mobile = (String) row.get("mobile");
            String name = (String) row.get("name");
            String hashPwd = (String) row.get("hash_pwd");
            int disabled = row.get("disabled") == null ? 0 : ((Number) row.get("disabled")).intValue();
            int kbAdmin = row.get("kb_admin") == null ? 0 : ((Number) row.get("kb_admin")).intValue();

            jdbcTemplate.update(
                    "INSERT INTO sys_user (id, mobile, name, hash_pwd, disabled, must_change_pwd) "
                            + "VALUES (?, ?, ?, ?, ?, 0) "
                            + "ON DUPLICATE KEY UPDATE id = id, name = VALUES(name), "
                            + "hash_pwd = VALUES(hash_pwd), disabled = VALUES(disabled)",
                    sourceId, mobile, name == null ? "" : name,
                    hashPwd == null ? "" : hashPwd, disabled);

            bindRole(sourceId, kbAdmin == 1 ? SeedService.ROLE_KB_ADMIN : SeedService.ROLE_USER);
            migrated++;
        }
        log.info("user migration completed: {} rows", migrated);
        return migrated;
    }

    /**
     * 绑定角色（源用户 id 即目标 uid）。
     *
     * @param uid 用户 id
     * @param roleCode 角色 code
     */
    private void bindRole(long uid, String roleCode) {
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, roleCode);
        jdbcTemplate.update(
                "INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?) "
                        + "ON DUPLICATE KEY UPDATE role_id = role_id",
                uid, roleId);
    }
}
