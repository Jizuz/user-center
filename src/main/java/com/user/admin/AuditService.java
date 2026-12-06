package com.user.admin;

import java.util.LinkedHashMap;
import java.util.Map;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * 管理操作审计（spec: user-center-admin「管理写操作强制审计留痕」）。
 *
 * <p><b>失败阻断</b>：审计写入与被审计的变更处于**同一事务**——审计写不进去，
 * 变更一并回滚，管理操作不产生任何效果（spec 强制要求）。
 *
 * <p><b>强制同事务</b>：写入前校验当前确有活跃事务——脱离事务调用即失败，
 * 杜绝「变更已生效但审计没落库」的中间态。
 * （不用 {@code @Transactional(propagation = MANDATORY)}：那会让桩化调用本身也走事务拦截，
 * 审计失败场景将无法被测试直接复现。）
 */
@Service
public class AuditService {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    /**
     * 构造审计服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板（仅 user.* 权限）
     * @param objectMapper JSON 序列化器
     */
    public AuditService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                        ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    /**
     * 写一条审计条目。
     *
     * @param adminUid 操作者（管理员 uid）
     * @param action 动作标识（如 {@code user.disable} / {@code scope.update}）
     * @param targetType 目标类型（{@code user} / {@code role} / {@code scope} / {@code client}）
     * @param targetId 目标标识
     * @param before 变更前摘要（可空）
     * @param after 变更后摘要（可空）
     * @param traceId 链路标识
     * @param highRisk 是否高危变更
     * @throws AuditWriteFailedException 审计写入失败（调用方事务随之回滚）
     */
    public void record(long adminUid, String action, String targetType, String targetId,
                       Object before, Object after, String traceId, boolean highRisk) {
        if (!TransactionSynchronizationManager.isActualTransactionActive()) {
            // 审计必须与管理变更同事务——否则变更生效而审计丢失
            throw new AuditWriteFailedException(
                    new IllegalStateException("审计写入必须在管理操作事务内进行"));
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("before", before);
        detail.put("after", after);
        String json;
        try {
            json = this.objectMapper.writeValueAsString(detail);
        } catch (JsonProcessingException e) {
            throw new AuditWriteFailedException(e);
        }
        try {
            this.jdbcTemplate.update(
                    "INSERT INTO sys_audit_log (admin_uid, action, target_type, target_id, "
                            + "detail, trace_id, high_risk) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    adminUid, action, targetType, targetId, json,
                    traceId == null ? "" : traceId, highRisk ? 1 : 0);
        } catch (RuntimeException e) {
            throw new AuditWriteFailedException(e);
        }
    }
}
