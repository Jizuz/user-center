package com.user.admin;

import jakarta.servlet.http.HttpServletRequest;

import com.user.api.ApiResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * 管理面异常处理——统一业务响应包装。
 *
 * <p>只作用于 {@code com.user.admin} 下的控制器：协议端点（{@code /oauth/*}）
 * 与门户各自有自己的响应契约，**不套**本包装。
 */
@RestControllerAdvice(basePackages = "com.user.admin")
public class AdminExceptionHandler {

    private static final Logger log =
            LoggerFactory.getLogger(AdminExceptionHandler.class);

    /**
     * 业务码 → HTTP 状态。
     *
     * <p>管理面统一使用「HTTP 状态表达类别 + 业务码表达原因」：
     * 状态码让代理与监控可以直接分类，业务码让前端能精确定位。
     *
     * @param code 业务码
     * @return HTTP 状态
     */
    private static HttpStatus statusOf(int code) {
        if (code == BizCode.UNAUTHENTICATED) {
            return HttpStatus.UNAUTHORIZED;
        }
        if (code == BizCode.FORBIDDEN || code == BizCode.PASSWORD_CHANGE_REQUIRED) {
            return HttpStatus.FORBIDDEN;
        }
        if (code == BizCode.HIGH_RISK_UNCONFIRMED) {
            return HttpStatus.CONFLICT;
        }
        if (code >= 50000) {
            return HttpStatus.INTERNAL_SERVER_ERROR;
        }
        return HttpStatus.BAD_REQUEST;
    }

    /**
     * 业务异常 → 对应业务码。
     *
     * @param e 业务异常
     * @param request 当前请求
     * @return 业务包装响应
     */
    @ExceptionHandler(AdminBusinessException.class)
    public ResponseEntity<java.util.Map<String, Object>> handleBusiness(
            AdminBusinessException e, HttpServletRequest request) {
        return ResponseEntity.status(statusOf(e.code()))
                .body(ApiResponse.fail(e.code(), e.getMessage(), request));
    }

    /**
     * 管理权限不足 → 403（方法级鉴权拒绝）。
     *
     * <p>注：方法级鉴权的拒绝发生在控制器调用内部，会先被本
     * 处理器捕获——若无专项处理，会被「其它异常」兜底成 500，
     * 必须显式区分。
     *
     * @param e 异常
     * @param request 当前请求
     * @return 业务包装响应
     */
    @ExceptionHandler(org.springframework.security.access.AccessDeniedException.class)
    public ResponseEntity<java.util.Map<String, Object>> handleAccessDenied(
            org.springframework.security.access.AccessDeniedException e,
            HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(ApiResponse.fail(BizCode.FORBIDDEN, "管理权限不足", request));
    }

    /**
     * 未认证 → 401。
     *
     * @param e 异常
     * @param request 当前请求
     * @return 业务包装响应
     */
    @ExceptionHandler(org.springframework.security.core.AuthenticationException.class)
    public ResponseEntity<java.util.Map<String, Object>> handleAuthentication(
            org.springframework.security.core.AuthenticationException e,
            HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(ApiResponse.fail(BizCode.UNAUTHENTICATED,
                        "未认证或令牌无效", request));
    }

    /**
     * 审计写入失败 → 50000（spec 强制：审计落库失败须阻断管理操作）。
     *
     * @param e 异常
     * @param request 当前请求
     * @return 业务包装响应
     */
    @ExceptionHandler(AuditWriteFailedException.class)
    public ResponseEntity<java.util.Map<String, Object>> handleAuditFailure(
            AuditWriteFailedException e, HttpServletRequest request) {
        log.error("审计写入失败，管理操作已阻断: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(ApiResponse.fail(BizCode.AUDIT_WRITE_FAILED,
                        "审计写入失败，操作已阻断", request));
    }

    /**
     * 兜底：未预期异常 → 50001（不泄漏堆栈细节）。
     *
     * @param e 异常
     * @param request 当前请求
     * @return 业务包装响应
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<java.util.Map<String, Object>> handleOther(
            Exception e, HttpServletRequest request) {
        log.error("管理接口异常", e);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(ApiResponse.fail(BizCode.INTERNAL_ERROR, "服务内部错误", request));
    }
}
