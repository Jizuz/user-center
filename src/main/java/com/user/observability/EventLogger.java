package com.user.observability;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * 事件 JSON 日志（design D11；依据 design/全链路埋点指标监控技改.md §6.3）。
 *
 * <p>事件 schema 对齐 YiBot 既有结构：{@code {event, trace_id, ts, dims...}}——
 * 供 veritas 按「事件 → 指标」搬运，不在监控侧另造埋点口径。
 *
 * <p>安全：敏感字段（密码 / 令牌 / 证件等）一律脱敏为掩码，**不落明文**。
 */
@Component
public class EventLogger {

    /** 敏感字段名（小写匹配）——其值一律掩码。 */
    private static final Set<String> SENSITIVE_FIELDS = Set.of(
            "password", "passwd", "pwd", "secret", "token", "access_token",
            "refresh_token", "id_token", "authorization", "id_number", "idcard",
            "credential", "private_key");

    /** 掩码占位符。 */
    private static final String MASK = "***";

    private static final Logger log = LoggerFactory.getLogger(EventLogger.class);

    private final ObjectMapper objectMapper;

    /**
     * 构造事件日志器。
     *
     * @param objectMapper JSON 序列化器
     */
    public EventLogger(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /**
     * 记录一条事件（不含维度）。
     *
     * @param event 事件名
     * @param traceId 链路标识，可为空
     * @return 序列化后的事件 JSON（便于测试断言）
     */
    public String capture(String event, String traceId) {
        return capture(event, traceId, Map.of());
    }

    /**
     * 记录一条事件。
     *
     * @param event 事件名
     * @param traceId 链路标识，可为空
     * @param dims 维度字段（敏感字段自动脱敏）
     * @return 序列化后的事件 JSON（便于测试断言）
     */
    public String capture(String event, String traceId, Map<String, ?> dims) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", event);
        payload.put("trace_id", traceId);
        payload.put("ts", Instant.now().toString());
        dims.forEach((key, value) -> payload.put(key, maskIfSensitive(key, value)));

        String json;
        try {
            json = objectMapper.writeValueAsString(payload);
        } catch (Exception e) {
            // 观测失败不阻断业务（与「计量失败不影响主流程」哲学一致）
            log.warn("event serialize failed: event={}", event, e);
            return "{}";
        }
        log.info("{}", json);
        return json;
    }

    /**
     * 敏感字段脱敏。
     *
     * @param key 字段名
     * @param value 字段值
     * @return 脱敏后的值
     */
    private static Object maskIfSensitive(String key, Object value) {
        String lower = key == null ? "" : key.toLowerCase(Locale.ROOT);
        for (String sensitive : SENSITIVE_FIELDS) {
            if (lower.contains(sensitive)) {
                return MASK;
            }
        }
        return value;
    }
}
