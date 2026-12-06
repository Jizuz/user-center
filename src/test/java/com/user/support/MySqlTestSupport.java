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
     * 应用账号连接串（指向 {@code user} 库）。
     *
     * @return JDBC 连接串
     */
    public static String jdbcUrl() {
        return EXTERNAL_URL != null ? EXTERNAL_URL : MYSQL.getJdbcUrl();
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
            return EXTERNAL_URL.replace("/user?", "/mysql?");
        }
        return MYSQL.getJdbcUrl().replace("/user?", "/mysql?");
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
