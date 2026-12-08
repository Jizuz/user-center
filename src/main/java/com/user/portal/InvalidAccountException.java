package com.user.portal;

/**
 * 账号格式非法异常（业务码 40106）。
 *
 * <p>登录即注册只对**手机号**开放——否则任意字符串都会成为新账号（垃圾账号）。
 * 非手机号标识（如系统内置账号 {@code admin}）**已登记**时可正常登录；
 * 未登记的非手机号标识一律拒绝。
 */
public class InvalidAccountException extends BadCredentialsException {

    /** 业务码：账号格式非法（与凭据错误 40105 区分）。 */
    public static final int BIZ_CODE = 40106;

    /** 提示语。 */
    public static final String MESSAGE = "账号格式非法：仅手机号可自助注册";

    /**
     * 构造账号格式非法异常。
     */
    public InvalidAccountException() {
        super(BIZ_CODE, MESSAGE);
    }
}
