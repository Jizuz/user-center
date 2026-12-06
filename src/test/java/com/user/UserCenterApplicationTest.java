package com.user;

import static org.assertj.core.api.Assertions.assertThat;

import com.user.support.MySqlTestSupport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

/**
 * 应用装配冒烟测试（task 1.1：工程骨架可启动）。
 *
 * <p>不依赖外部基础设施：Nacos / MySQL / Redis 均以 mock 或排除方式处理——
 * 骨架装配的失败应来自装配本身，而非基础设施不可达。
 */
@SpringBootTest(properties = {
        "spring.cloud.nacos.discovery.enabled=false",
        "spring.cloud.nacos.discovery.fail-fast=false",
        "spring.autoconfigure.exclude="
                + "org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.session.SessionAutoConfiguration",
        "spring.security.oauth2.authorizationserver.issuer=http://127.0.0.1:18090"
})
class UserCenterApplicationTest extends MySqlTestSupport {

    @Test
    @DisplayName("应用上下文可装配（启动不因缺基础设施而失败）")
    void contextLoads(ApplicationContext context) {
        assertThat(context).isNotNull();
        assertThat(context.getEnvironment().getProperty("spring.application.name"))
                .isEqualTo("dubhe-user-center");
    }
}
