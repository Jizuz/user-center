package com.user.config;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * JDBC 模板装配。
 *
 * <p>两个模板职责严格分离（design D12）：
 * <ul>
 *   <li>{@link #jdbcTemplate}——应用运行账号，只读写 {@code user} 库（默认，主 bean）；</li>
 *   <li>{@link #migrationJdbcTemplate}——迁移账号，可跨库读剥离方 {@code chatte} 库，
 *       仅供一次性数据迁移使用，迁移完成后即吊销。</li>
 * </ul>
 *
 * <p>注：Spring Boot 的 {@code JdbcTemplateAutoConfiguration} 带
 * {@code @ConditionalOnMissingBean(JdbcOperations.class)}——此处一旦声明任一
 * {@code JdbcTemplate}，自动装配即退让，故两个模板都须显式声明。
 */
@Configuration
public class JdbcTemplateConfig {

    /**
     * 应用运行用 JDBC 模板（默认主 bean，账号仅授 {@code user.*}）。
     *
     * @param dataSource 应用数据源
     * @return JDBC 模板
     */
    @Bean
    @Primary
    public JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }

    /**
     * 迁移专用 JDBC 模板（跨库读源表用）。
     *
     * @param url 迁移账号 JDBC 连接串
     * @param user 迁移账号
     * @param password 迁移账号口令
     * @return 迁移用 JDBC 模板
     */
    @Bean
    public JdbcTemplate migrationJdbcTemplate(
            @Value("${user-center.migration.url:}") String url,
            @Value("${user-center.migration.user:}") String user,
            @Value("${user-center.migration.password:}") String password) {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setUrl(url);
        dataSource.setUsername(user);
        dataSource.setPassword(password);
        return new JdbcTemplate(dataSource);
    }
}
