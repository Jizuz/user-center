package com.user.support;

import org.junit.jupiter.api.AfterAll;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MySQLContainer;

/**
 * 真实 MySQL 集成测试基座。
 *
 * <p>用真库而非内存替身——迁移脚本、DDL 约束（唯一索引 / JSON 列）与
 * 账号库级权限都必须跑在真 MySQL 上才有意义。
 *
 * <p>两种运行方式：
 * <ul>
 *   <li><b>外部 MySQL</b>（默认优先）：设 {@code TEST_MYSQL_URL} 等环境变量或
 *       {@code -Dtest.mysql.url} 系统属性——本机/CI 已备好 MySQL 时用；</li>
 *   <li><b>Testcontainers</b>：未设上述变量时自动拉起 {@code mysql:8.0} 容器
 *       （CI 推荐，需可访问 Docker socket）。</li>
 * </ul>
 *
 * <p><b>库隔离</b>：外部模式下测试一律落在**独立 schema**（默认 {@code <联调库>_test}，
 * 可用 {@code TEST_MYSQL_SCHEMA} / {@code -Dtest.mysql.schema} 覆盖），
 * 联调库 {@code user} 不被测试触碰——否则 Flyway 迁移 + 种子会重写
 * {@code sys_client.client_secret} 哈希、冲掉验收账号的角色绑定。
 * 容器模式天然隔离（一次性容器，用完即弃）。
 */
public abstract class MySqlTestSupport {

    /** 外部 MySQL 连接串（空则用容器）。 */
    private static final String EXTERNAL_URL = firstNonBlank(
            System.getProperty("test.mysql.url"), System.getenv("TEST_MYSQL_URL"));

    /** 外部 MySQL 应用账号。 */
    private static final String EXTERNAL_USER = firstNonBlank(
            System.getProperty("test.mysql.user"), System.getenv("TEST_MYSQL_USER"));

    /** 外部 MySQL 应用账号口令。 */
    private static final String EXTERNAL_PASSWORD = firstNonBlank(
            System.getProperty("test.mysql.password"), System.getenv("TEST_MYSQL_PASSWORD"));

    /** 外部 MySQL 管理账号（迁移 / 建库 / 授权用，与应用账号分离）。 */
    private static final String EXTERNAL_ADMIN_USER = firstNonBlank(
            System.getProperty("test.mysql.admin.user"), System.getenv("TEST_MYSQL_ADMIN_USER"));

    /** 外部 MySQL 管理账号口令。 */
    private static final String EXTERNAL_ADMIN_PASSWORD = firstNonBlank(
            System.getProperty("test.mysql.admin.password"), System.getenv("TEST_MYSQL_ADMIN_PASSWORD"));

    /** 容器实例（外部模式为 null）。 */
    protected static final MySQLContainer<?> MYSQL;

    static {
        if (EXTERNAL_URL == null) {
            MYSQL = new MySQLContainer<>("mysql:8.0")
                    .withDatabaseName("user")
                    .withUsername("dubhe_user_center")
                    .withPassword("test-pwd")
                    .withCommand("--character-set-server=utf8mb4",
                            "--collation-server=utf8mb4_unicode_ci");
            MYSQL.start();
        } else {
            MYSQL = null;
        }
    }

    /**
     * 关闭容器（外部模式无需处理）。
     */
    @AfterAll
    static void stopContainer() {
        if (MYSQL != null) {
            MYSQL.stop();
        }
    }

    /**
     * 联调 schema 名（外部模式：连接串里的库名；容器模式：容器库名）。
     *
     * @return schema 名
     */
    public static String devSchema() {
        if (EXTERNAL_URL != null) {
            return schemaOf(EXTERNAL_URL);
        }
        return MYSQL.getDatabaseName();
    }

    /**
     * 测试 schema 名——<b>与联调 schema 隔离</b>。
     *
     * <p>显式指定优先（{@code TEST_MYSQL_SCHEMA} / {@code -Dtest.mysql.schema}）；
     * 否则外部模式取 {@code <联调库>_test}，容器模式取容器自身库（一次性，天然隔离）。
     *
     * @return schema 名
     */
    public static String testSchema() {
        String explicit = firstNonBlank(
                System.getProperty("test.mysql.schema"), System.getenv("TEST_MYSQL_SCHEMA"));
        if (explicit != null) {
            return explicit;
        }
        if (EXTERNAL_URL == null) {
            return devSchema();
        }
        return devSchema() + "_test";
    }

    /**
     * 应用账号连接串（指向**测试 schema**）。
     *
     * @return JDBC 连接串
     */
    public static String jdbcUrl() {
        if (EXTERNAL_URL == null) {
            return MYSQL.getJdbcUrl();
        }
        return withSchema(EXTERNAL_URL, testSchema());
    }

    /**
     * 按 schema 名生成连接串（跨库场景，如验证「应用账号无 chatte 库权限」）。
     *
     * @param schema 目标 schema 名
     * @return JDBC 连接串
     */
    public static String jdbcUrlForSchema(String schema) {
        if (EXTERNAL_URL == null) {
            return MYSQL.getJdbcUrl().replace("/" + MYSQL.getDatabaseName() + "?",
                    "/" + schema + "?");
        }
        return withSchema(EXTERNAL_URL, schema);
    }

    /**
     * 应用账号名。
     *
     * @return 账号名
     */
    public static String appUser() {
        return EXTERNAL_URL != null ? EXTERNAL_USER : MYSQL.getUsername();
    }

    /**
     * 应用账号口令。
     *
     * @return 口令
     */
    public static String appPassword() {
        return EXTERNAL_URL != null ? EXTERNAL_PASSWORD : MYSQL.getPassword();
    }

    /**
     * 管理账号连接串（同一实例，跨库管理用）。
     *
     * @return JDBC 连接串
     */
    public static String adminJdbcUrl() {
        if (EXTERNAL_URL != null) {
            return withSchema(EXTERNAL_URL, "mysql");
        }
        return MYSQL.getJdbcUrl().replace("/" + MYSQL.getDatabaseName() + "?", "/mysql?");
    }

    /**
     * 管理账号名。
     *
     * @return 账号名
     */
    public static String adminUser() {
        return EXTERNAL_URL != null ? EXTERNAL_ADMIN_USER : MYSQL.getUsername();
    }

    /**
     * 管理账号口令。
     *
     * @return 口令
     */
    public static String adminPassword() {
        return EXTERNAL_URL != null ? EXTERNAL_ADMIN_PASSWORD : MYSQL.getPassword();
    }

    /**
     * 注入容器数据源。
     *
     * @param registry 属性注册表
     */
    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        // 上下文启动前（Flyway 之前）确保测试 schema 就位
        ensureTestSchemaReady();
        registry.add("spring.datasource.url", MySqlTestSupport::jdbcUrl);
        registry.add("spring.datasource.username", MySqlTestSupport::appUser);
        registry.add("spring.datasource.password", MySqlTestSupport::appPassword);
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "none");
        registry.add("spring.flyway.enabled", () -> "true");
        registry.add("spring.flyway.locations", () -> "classpath:db/migration");
    }

    /**
     * 管理账号的 JdbcTemplate——用于跨库管理（建源表 / 授权 / 审计），
     * 与应用账号严格分离（应用账号仅有 {@code user.*} 权限）。
     *
     * @return 管理用 JdbcTemplate
     */
    public static org.springframework.jdbc.core.JdbcTemplate adminJdbcTemplate() {
        return new org.springframework.jdbc.core.JdbcTemplate(
                new org.springframework.jdbc.datasource.DriverManagerDataSource(
                        adminJdbcUrl(), adminUser(), adminPassword()));
    }

    /**
     * 确保测试 schema 存在且应用账号对其有权限（外部模式）。
     *
     * <p>用管理账号建库并授权；无管理账号时降级为「假定应用账号已有权限」。
     */
    private static void ensureTestSchemaReady() {
        if (EXTERNAL_URL == null) {
            // 容器模式：一次性容器，库随用随弃
            return;
        }
        try (java.sql.Connection conn = java.sql.DriverManager.getConnection(
                adminJdbcUrl(), adminUser(), adminPassword());
             java.sql.Statement st = conn.createStatement()) {
            st.execute("CREATE DATABASE IF NOT EXISTS `" + testSchema()
                    + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            st.execute("GRANT ALL PRIVILEGES ON `" + testSchema() + "`.* TO '"
                    + appUser() + "'@'%'");
        } catch (java.sql.SQLException e) {
            System.err.println("[测试库] 创建/授权测试 schema 失败（降级：假定应用账号已有权限）："
                    + e.getMessage());
        }
    }

    /**
     * 从连接串取 schema 名。
     *
     * @param url JDBC 连接串
     * @return schema 名
     */
    private static String schemaOf(String url) {
        String head = url.contains("?") ? url.substring(0, url.indexOf('?')) : url;
        int slash = head.lastIndexOf('/');
        return slash < 0 ? "" : head.substring(slash + 1);
    }

    /**
     * 替换连接串里的 schema 名（保留连接参数）。
     *
     * @param url JDBC 连接串
     * @param schema 目标 schema 名
     * @return 替换后的连接串
     */
    private static String withSchema(String url, String schema) {
        int q = url.indexOf('?');
        String head = q >= 0 ? url.substring(0, q) : url;
        String tail = q >= 0 ? url.substring(q) : "";
        int slash = head.lastIndexOf('/');
        return head.substring(0, slash + 1) + schema + tail;
    }

    /**
     * 取首个非空字符串。
     *
     * @param values 候选值
     * @return 首个非空值；全空则返回 {@code null}
     */
    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }
}
