package com.user.portal;

/**
 * 凭据错误异常（统一失败口径，防撞库探测）。
 *
 * <p>已存在账号口错、账号被封禁——一律以**同一**业务码与同一提示语拒绝，
 * 不区分失败原因，调用方无法据此判断账号是否存在。
 */
public class BadCredentialsException extends RuntimeException {

    /** 业务码：手机号或密码错误（对齐平台业务码段 40101~40199）。 */
    public static final int BIZ_CODE = 40105;

    /** 统一提示语。 */
    public static final String MESSAGE = "手机号或密码错误";

    /**
     * 构造凭据错误异常。
     */
    public BadCredentialsException() {
        super(MESSAGE);
    }

    /**
     * 业务码。
     *
     * @return 业务码
     */
    public int getBizCode() {
        return BIZ_CODE;
    }
}
