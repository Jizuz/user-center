package com.user.admin;

/**
 * 管理面业务异常（携带业务码，由 {@link AdminExceptionHandler} 统一包装为
 * {@code {code,msg,data,trace_id}}）。
 */
public class AdminBusinessException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** 业务码。 */
    private final int code;

    /**
     * 构造业务异常。
     *
     * @param code 业务码
     * @param msg 提示
     */
    public AdminBusinessException(int code, String msg) {
        super(msg);
        this.code = code;
    }

    /**
     * 业务码。
     *
     * @return 业务码
     */
    public int code() {
        return this.code;
    }
}
