package com.user.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.user.support.MySqlTestSupport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

/**
 * 健康检查端点测试（task 1.1：启动健康检查通过）。
 */
@SpringBootTest(properties = {
        "spring.cloud.nacos.discovery.enabled=false",
        "spring.cloud.nacos.discovery.fail-fast=false",
        "spring.autoconfigure.exclude="
                + "org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.session.SessionAutoConfiguration",
        "management.endpoints.web.exposure.include=health,info,prometheus"
})
@AutoConfigureMockMvc
class HealthEndpointTest extends MySqlTestSupport {

    @Autowired
    private MockMvc mockMvc;

    @Test
    @DisplayName("actuator 健康端点可用（UP）")
    void healthEndpointIsUp() throws Exception {
        String body = mockMvc.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/actuator/health"))
                .andReturn()
                .getResponse()
                .getContentAsString();

        assertThat(body).contains("\"status\":\"UP\"");
    }
}
