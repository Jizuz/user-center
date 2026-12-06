package com.user.service;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 种子数据装配（task 2.2 / 2.3；design §存储设计「种子数据（幂等脚本）」）。
 *
 * <p>幂等：全部写入走「存在则更新、不存在则插入」，重复执行结果一致——
 * 可随时安全重跑（如管理台改了角色 scope 后重新对齐基线）。
 *
 * <p>种子内容：
 * <ul>
 *   <li>角色 {@code user}（内置）：weather:*:read / rights:{uid}:read / rights:{uid}:write /
 *       store:*:read / kb:*:read——**对齐现状 YiBot build_user_scopes() 基线**；</li>
 *   <li>角色 {@code kb_admin}：user 全集 + kb:*:write；</li>
 *   <li>角色 {@code admin}（内置）：admin:user:read/write / admin:role:write /
 *       admin:scope:write / admin:client:write / admin:audit:read；</li>
 *   <li>客户端 {@code chatte} / {@code station}：redirect 精确白名单 + 强制 PKCE；</li>
 *   <li>用户 {@code admin}：bcrypt('admin') + 角色 admin + must_change_pwd=1。</li>
 * </ul>
 */
@Service
public class SeedService {

    private static final Logger log = LoggerFactory.getLogger(SeedService.class);

    /** 角色 code。 */
    public static final String ROLE_USER = "user";
    public static final String ROLE_KB_ADMIN = "kb_admin";
    public static final String ROLE_ADMIN = "admin";

    /** 客户端 id。 */
    public static final String CLIENT_CHATTE = "chatte";
    public static final String CLIENT_STATION = "station";

    /** 预置管理员账号（首登强制改密）。 */
    public static final String ADMIN_MOBILE = "admin";

    /**
     * 预置管理员的 bcrypt 哈希（Python {@code bcrypt} 生成，cost 12，明文为 {@code admin}）。
     *
     * <p>前缀 {@code $2b$}——Java 侧 {@code BCryptPasswordEncoder} 兼容 {@code $2a$}/{@code $2b$}。
     */
    public static final String ADMIN_PASSWORD_HASH =
            "$2b$12$DrHWPuNkIXByy3WylnqIs.lwqvMXXOP1iQjpxUFk1iKOsbcDqLTdy";

    /** 普通用户角色的 scope 模板（对齐现状基线）。 */
    private static final List<String> USER_SCOPE_TEMPLATES = List.of(
            "weather:*:read",
            "rights:{uid}:read",
            "rights:{uid}:write",
            "store:*:read",
            "kb:*:read");

    /** 知识库管理员额外 scope 模板。 */
    private static final String KB_ADMIN_EXTRA_SCOPE = "kb:*:write";

    /** 管理员角色的 scope 模板。 */
    private static final List<String> ADMIN_SCOPE_TEMPLATES = List.of(
            "admin:user:read",
            "admin:user:write",
            "admin:role:write",
            "admin:scope:write",
            "admin:client:write",
            "admin:audit:read");

    private final JdbcTemplate jdbcTemplate;

    /**
     * 构造种子服务。
     *
     * @param jdbcTemplate JDBC 模板
     */
    public SeedService(
            @org.springframework.beans.factory.annotation.Qualifier("jdbcTemplate")
            JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * 执行种子装配（幂等，可重复执行）。
     */
    @Transactional
    public void seed() {
        seedScopes();
        seedRoles();
        seedRoleScopeBindings();
        seedClients();
        seedAdminUser();
        log.info("seed completed (idempotent)");
    }

    /**
     * 写入 scope 字典。
     */
    private void seedScopes() {
        for (String template : allScopeTemplates()) {
            jdbcTemplate.update(
                    "INSERT INTO sys_scope (template, description, high_risk, enabled) "
                            + "VALUES (?, ?, ?, 1) "
                            + "ON DUPLICATE KEY UPDATE description = VALUES(description), "
                            + "high_risk = VALUES(high_risk), enabled = VALUES(enabled)",
                    template, describe(template), isHighRisk(template));
        }
    }

    /**
     * 写入角色。
     */
    private void seedRoles() {
        upsertRole(ROLE_USER, "普通用户", "问诊用户的默认角色", true);
        upsertRole(ROLE_KB_ADMIN, "知识库管理员", "可管理知识库内容", false);
        upsertRole(ROLE_ADMIN, "平台管理员", "用户 / 角色 / scope / 客户端 / 审计管理", true);
    }

    /**
     * 写入角色-scope 绑定（先清后建，保证与基线一致）。
     */
    private void seedRoleScopeBindings() {
        bindScopes(ROLE_USER, USER_SCOPE_TEMPLATES);
        bindScopes(ROLE_KB_ADMIN, withExtra(USER_SCOPE_TEMPLATES, KB_ADMIN_EXTRA_SCOPE));
        bindScopes(ROLE_ADMIN, ADMIN_SCOPE_TEMPLATES);
    }

    /**
     * 写入 OIDC 客户端注册。
     */
    private void seedClients() {
        upsertClient(CLIENT_CHATTE, "Chatte 用户端",
                "[\"http://localhost:5173/callback\"]", "[]");
        upsertClient(CLIENT_STATION, "Station 用户中心门户",
                "[\"http://localhost:5174/callback\"]", "[]");
    }

    /**
     * 写入预置管理员（首登强制改密）。
     */
    private void seedAdminUser() {
        jdbcTemplate.update(
                "INSERT INTO sys_user (mobile, name, hash_pwd, disabled, must_change_pwd) "
                        + "VALUES (?, '平台管理员', ?, 0, 1) "
                        + "ON DUPLICATE KEY UPDATE name = VALUES(name), hash_pwd = VALUES(hash_pwd)",
                ADMIN_MOBILE, ADMIN_PASSWORD_HASH);

        Long userId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = ?", Long.class, ADMIN_MOBILE);
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, ROLE_ADMIN);
        jdbcTemplate.update(
                "INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?) "
                        + "ON DUPLICATE KEY UPDATE gmt_expire = NULL",
                userId, roleId);
    }

    /**
     * 写入或更新角色。
     *
     * @param code 角色 code
     * @param name 角色名
     * @param description 描述
     * @param builtin 是否内置
     */
    private void upsertRole(String code, String name, String description, boolean builtin) {
        jdbcTemplate.update(
                "INSERT INTO sys_role (code, name, description, builtin) VALUES (?, ?, ?, ?) "
                        + "ON DUPLICATE KEY UPDATE name = VALUES(name), "
                        + "description = VALUES(description), builtin = VALUES(builtin)",
                code, name, description, builtin ? 1 : 0);
    }

    /**
     * 写入或更新客户端。
     *
     * @param clientId 客户端标识
     * @param name 客户端名
     * @param redirectUris 回调白名单（JSON 数组）
     * @param postLogoutUris 登出跳转白名单（JSON 数组）
     */
    private void upsertClient(String clientId, String name, String redirectUris,
                              String postLogoutUris) {
        jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "client_secret, require_pkce, access_token_ttl_min, "
                        + "refresh_token_ttl_days, enabled) "
                        + "VALUES (?, ?, ?, ?, ?, 1, 30, 7, 1) "
                        + "ON DUPLICATE KEY UPDATE client_name = VALUES(client_name), "
                        + "redirect_uris = VALUES(redirect_uris), "
                        + "post_logout_uris = VALUES(post_logout_uris), "
                        + "client_secret = VALUES(client_secret), "
                        + "require_pkce = VALUES(require_pkce), enabled = VALUES(enabled)",
                clientId, name, redirectUris, postLogoutUris, clientSecretHash());
    }

    /**
     * 客户端密钥的 bcrypt 哈希。
     *
     * <p>明文仅经环境变量投递给前端（{@code USER_CENTER_CLIENT_SECRET}），
     * 库中只存哈希。
     *
     * @return bcrypt 哈希
     */
    private String clientSecretHash() {
        String plain = System.getenv().getOrDefault("USER_CENTER_CLIENT_SECRET",
                "user-center-dev-client-secret");
        return new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                .encode(plain);
    }

    /**
     * 绑定角色 scope（先解绑再绑，保证与基线一致）。
     *
     * @param roleCode 角色 code
     * @param templates scope 模板集合
     */
    private void bindScopes(String roleCode, List<String> templates) {
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, roleCode);
        jdbcTemplate.update("DELETE FROM sys_role_scope WHERE role_id = ?", roleId);
        for (String template : templates) {
            Long scopeId = jdbcTemplate.queryForObject(
                    "SELECT id FROM sys_scope WHERE template = ?", Long.class, template);
            jdbcTemplate.update(
                    "INSERT INTO sys_role_scope (role_id, scope_id) VALUES (?, ?) "
                            + "ON DUPLICATE KEY UPDATE role_id = role_id",
                    roleId, scopeId);
        }
    }

    /**
     * 全部 scope 模板。
     *
     * @return 模板集合
     */
    private List<String> allScopeTemplates() {
        List<String> all = new java.util.ArrayList<>(USER_SCOPE_TEMPLATES);
        all.add(KB_ADMIN_EXTRA_SCOPE);
        all.addAll(ADMIN_SCOPE_TEMPLATES);
        return all;
    }

    /**
     * 在基础模板上追加一个。
     *
     * @param base 基础模板
     * @param extra 追加模板
     * @return 合并后的模板集合
     */
    private List<String> withExtra(List<String> base, String extra) {
        List<String> all = new java.util.ArrayList<>(base);
        all.add(extra);
        return all;
    }

    /**
     * 高危 scope 判定（scope 字典写操作属高危变更，需二次确认）。
     *
     * @param template 模板
     * @return 是否高危
     */
    private boolean isHighRisk(String template) {
        return template.startsWith("admin:");
    }

    /**
     * 模板描述。
     *
     * @param template 模板
     * @return 描述
     */
    private String describe(String template) {
        return "scope 模板：" + template;
    }
}
