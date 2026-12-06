package com.user.api;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.util.StringUtils;

/**
 * 平台统一业务响应结构（{@code {code, msg, data, trace_id}}）。
 *
 * <p>用于**管理接口与门户登录提交**；OAuth2 协议端点**不套**本包装
 * （标准格式即契约——design §接口契约）。
 */
public final class ApiResponse {

    /** 链路标识请求头。 */
    public static final String TRACE_ID_HEADER = "X-Request-Id";

    private ApiResponse() {
    }

    /**
     * 成功响应。
     *
     * @param data 业务数据
     * @param request 当前请求（用于取 trace_id）
     * @return 响应体
     */
    public static Map<String, Object> ok(Object data, HttpServletRequest request) {
        return envelope(0, "ok", data, request);
    }

    /**
     * 失败响应。
     *
     * @param code 业务码
     * @param msg 提示
     * @param request 当前请求（用于取 trace_id）
     * @return 响应体
     */
    public static Map<String, Object> fail(int code, String msg, HttpServletRequest request) {
        return envelope(code, msg, null, request);
    }

    /**
     * 组装响应体。
     *
     * @param code 业务码
     * @param msg 提示
     * @param data 业务数据
     * @param request 当前请求
     * @return 响应体
     */
    private static Map<String, Object> envelope(
            int code, String msg, Object data, HttpServletRequest request) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("code", code);
        payload.put("msg", msg);
        payload.put("data", data);
        payload.put("trace_id", traceId(request));
        return payload;
    }

    /**
     * 取链路标识：优先透传上游注入的 {@code X-Request-Id}，缺失则生成。
     *
     * @param request 当前请求
     * @return 链路标识
     */
    public static String traceId(HttpServletRequest request) {
        if (request == null) {
            return java.util.UUID.randomUUID().toString();
        }
        String traceId = request.getHeader(TRACE_ID_HEADER);
        return StringUtils.hasText(traceId) ? traceId : java.util.UUID.randomUUID().toString();
    }
}
