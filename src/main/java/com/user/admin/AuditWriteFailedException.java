package com.user.admin;

/**
 * 审计写入失败（spec: user-center-admin「审计写入失败阻断管理操作」）。
 *
 * <p>抛出该异常即意味着：本次管理写操作**未生效**——审计与变更同事务，
 * 审计写不进去，变更一并回滚。
 */
public class AuditWriteFailedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /**
     * 构造审计写入失败异常。
     *
     * @param cause 原始异常
     */
    public AuditWriteFailedException(Throwable cause) {
        super("审计写入失败", cause);
    }
}
