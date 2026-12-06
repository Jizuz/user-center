package com.user.admin;

/**
 * 管理面业务码（spec: user-center-admin）。
 *
 * <p>协议端点不套业务包装（标准格式即契约），管理面与门户统一走
 * {@code {code,msg,data,trace_id}}——业务码段如下：
 * <ul>
 *   <li>{@code 0} 成功；</li>
 *   <li>{@code 40001} 参数非法；</li>
 *   <li>{@code 40101} 未认证（缺令牌 / 令牌无效）；</li>
 *   <li>{@code 40301} 管理权限不足；</li>
 *   <li>{@code 40302} 尚需修改初始口令（首登强制改密）；</li>
 *   <li>{@code 40901} 高危变更未二次确认；</li>
 *   <li>{@code 50000} <b>审计写入失败</b>——管理操作被阻断（spec 强制要求该码）；</li>
 *   <li>{@code 50001} 其它内部错误。</li>
 * </ul>
 */
public final class BizCode {

    /** 成功。 */
    public static final int OK = 0;

    /** 参数非法。 */
    public static final int PARAM_INVALID = 40001;

    /** 未认证（缺令牌 / 令牌无效）。 */
    public static final int UNAUTHENTICATED = 40101;

    /** 管理权限不足。 */
    public static final int FORBIDDEN = 40301;

    /** 尚需修改初始口令（首登强制改密）。 */
    public static final int PASSWORD_CHANGE_REQUIRED = 40302;

    /** 高危变更未二次确认。 */
    public static final int HIGH_RISK_UNCONFIRMED = 40901;

    /** 审计写入失败——管理操作被阻断。 */
    public static final int AUDIT_WRITE_FAILED = 50000;

    /** 其它内部错误。 */
    public static final int INTERNAL_ERROR = 50001;

    private BizCode() {
    }
}
