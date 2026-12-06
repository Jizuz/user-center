package com.user.observability;

import static org.assertj.core.api.Assertions.assertThat;

import com.user.support.MySqlTestSupport;

import java.util.Map;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * 可观测装配契约测试
 * （design D11；依据 design/全链路埋点指标监控技改.md §6.3「user-center 新建即带」）。
 *
 * <p>验证：Micrometer + actuator 暴露 {@code /metrics}（含 JVM / HTTP 指标）；
 * 登录 / 令牌 / 管理操作事件按 {@code {event, trace_id}} JSON schema 输出。
 */
@SpringBootTest(properties = {
        "spring.cloud.nacos.discovery.enabled=false",
        "spring.cloud.nacos.discovery.fail-fast=false",
        "management.endpoints.web.exposure.include=health,info,prometheus",
        // Spring Boot 3.3 起测试上下文默认关闭 metrics export（ObservabilityContextCustomizer），
        // 须显式打开；用 registry 专属键——OnMetricsExportEnabledCondition 优先读它
        "management.prometheus.metrics.export.enabled=true",
        "spring.autoconfigure.exclude="
                + "org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.session.SessionAutoConfiguration"
})
@AutoConfigureMockMvc
class ObservabilityTest extends MySqlTestSupport {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private EventLogger eventLogger;

    @Test
    @DisplayName("actuator 暴露 prometheus 指标端点")
    void prometheusMetricsEndpointIsExposed() throws Exception {
        // 预热一次已完成请求——HTTP 计时器（http_server_requests_seconds）在请求结束后才发布
        mockMvc.perform(get("/actuator/health"));

        var result = mockMvc.perform(get("/actuator/prometheus")).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(result.getResponse().getContentAsString())
                .as("须暴露 Prometheus 文本协议指标")
                .contains("jvm_")
                .contains("http_server_requests_seconds");
    }

    @Test
    @DisplayName("指标带 application 标签（便于 veritas 区分服务）")
    void metricsCarryApplicationTag() throws Exception {
        String body = mockMvc.perform(get("/actuator/prometheus"))
                .andReturn().getResponse().getContentAsString();

        assertThat(body).contains("application=\"dubhe-user-center\"");
    }

    @Test
    @DisplayName("事件按 {event, trace_id} JSON schema 输出")
    void eventIsLoggedWithJsonSchema() throws Exception {
        var logged = eventLogger.capture("login_success", "trace-123");

        JsonNode json = objectMapper.readTree(logged);

        assertThat(json.get("event").asText()).isEqualTo("login_success");
        assertThat(json.get("trace_id").asText()).isEqualTo("trace-123");
        assertThat(json.has("ts")).as("事件须带时间戳").isTrue();
    }

    @Test
    @DisplayName("事件缺 trace_id 时不丢事件（置空而非抛错）")
    void eventWithoutTraceIdStillLogged() throws Exception {
        var logged = eventLogger.capture("token_issued", null);

        JsonNode json = objectMapper.readTree(logged);

        assertThat(json.get("event").asText()).isEqualTo("token_issued");
        assertThat(json.get("trace_id").isNull()).isTrue();
    }

    @Test
    @DisplayName("事件序列化不含敏感字段明文（密码不落日志）")
    void eventDoesNotLeakSensitiveFields() throws Exception {
        var logged = eventLogger.capture("login_failed", "trace-9",
                Map.of("mobile", "13800000000", "password", "secret"));

        JsonNode json = objectMapper.readTree(logged);
        assertThat(json.get("password").asText())
                .as("敏感字段值须被掩码（对齐 YiBot mask_sensitive：保留键名）")
                .isEqualTo("***");
        assertThat(logged).as("敏感值明文不得落日志").doesNotContain("secret");
    }
}
