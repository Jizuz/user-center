package com.user.admin;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 管理面——OIDC 客户端注册（spec: user-center-admin「客户端注册受白名单与开关约束」）。
 *
 * <p><b>高危</b>：客户端注册与回调地址白名单变更直接影响授权边界，
 * 审计条目标记 {@code high_risk=1}。
 */
@Service
public class AdminClientService {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final AuditService auditService;

    /**
     * 构造客户端管理服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * @param objectMapper JSON 序列化器
     * @param auditService 审计服务
     */
    public AdminClientService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
                              ObjectMapper objectMapper,
                              AuditService auditService) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
        this.auditService = auditService;
    }

    /**
     * 客户端列表。
     *
     * @param keyword 关键字
     * @return 列表
     */
    public List<Map<String, Object>> list(String keyword) {
        String like = "%" + (keyword == null ? "" : keyword.trim()) + "%";
        return this.jdbcTemplate.queryForList(
                "SELECT id, client_id, client_name, redirect_uris, post_logout_uris, "
                        + "require_pkce, access_token_ttl_min, refresh_token_ttl_days, enabled "
                        + "FROM sys_client WHERE client_id LIKE ? OR client_name LIKE ? ORDER BY id",
                like, like);
    }

    /**
     * 客户端详情。
     *
     * @param clientId 客户端标识
     * @return 详情
     */
    public Map<String, Object> detail(String clientId) {
        List<Map<String, Object>> rows = this.jdbcTemplate.queryForList(
                "SELECT id, client_id, client_name, redirect_uris, post_logout_uris, "
                        + "require_pkce, access_token_ttl_min, refresh_token_ttl_days, enabled "
                        + "FROM sys_client WHERE client_id = ?",
                clientId);
        if (rows.isEmpty()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "客户端不存在");
        }
        return new LinkedHashMap<>(rows.get(0));
    }

    /**
     * 注册客户端（高危）。
     *
     * @param clientId 客户端标识
     * @param clientName 名称
     * @param redirectUris 回调白名单
     * @param postLogoutUris 登出回跳白名单
     * @param requirePkce 是否强制 PKCE
     * @param accessTokenTtlMin 访问令牌有效期（分钟）
     * @param refreshTokenTtlDays 刷新令牌有效期（天）
     * @param enabled 是否启用
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 新增结果
     */
    @Transactional
    public Map<String, Object> create(String clientId, String clientName,
                                      List<String> redirectUris, List<String> postLogoutUris,
                                      boolean requirePkce, int accessTokenTtlMin,
                                      int refreshTokenTtlDays, boolean enabled,
                                      long adminUid, String traceId) {
        if (clientId == null || clientId.isBlank()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "client_id 不得为空");
        }
        requireUris(redirectUris);
        this.jdbcTemplate.update(
                "INSERT INTO sys_client (client_id, client_name, redirect_uris, post_logout_uris, "
                        + "require_pkce, access_token_ttl_min, refresh_token_ttl_days, enabled) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                clientId.trim(), clientName == null ? clientId.trim() : clientName,
                toJson(redirectUris), toJson(postLogoutUris),
                requirePkce ? 1 : 0, accessTokenTtlMin, refreshTokenTtlDays,
                enabled ? 1 : 0);
        Map<String, Object> after = detail(clientId.trim());
        this.auditService.record(adminUid, "client.create", "client", clientId.trim(),
                Map.of(), after, traceId, true);
        return after;
    }

    /**
     * 修改客户端（高危——回调地址变更直接影响授权边界）。
     *
     * @param clientId 客户端标识
     * @param clientName 名称
     * @param redirectUris 回调白名单
     * @param postLogoutUris 登出回跳白名单
     * @param requirePkce 是否强制 PKCE
     * @param enabled 是否启用
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     * @return 修改后详情
     */
    @Transactional
    public Map<String, Object> update(String clientId, String clientName,
                                      List<String> redirectUris, List<String> postLogoutUris,
                                      boolean requirePkce, boolean enabled,
                                      long adminUid, String traceId) {
        Map<String, Object> before = detail(clientId);
        if (redirectUris != null) {
            requireUris(redirectUris);
        }
        this.jdbcTemplate.update(
                "UPDATE sys_client SET client_name = ?, redirect_uris = ?, post_logout_uris = ?, "
                        + "require_pkce = ?, enabled = ? WHERE client_id = ?",
                clientName == null ? before.get("client_name") : clientName,
                redirectUris == null ? before.get("redirect_uris") : toJson(redirectUris),
                postLogoutUris == null ? before.get("post_logout_uris") : toJson(postLogoutUris),
                requirePkce ? 1 : 0, enabled ? 1 : 0, clientId);
        Map<String, Object> after = detail(clientId);
        this.auditService.record(adminUid, "client.update", "client", clientId,
                before, after, traceId, true);
        return after;
    }

    /**
     * 删除客户端（高危）。
     *
     * @param clientId 客户端标识
     * @param adminUid 操作者 uid
     * @param traceId 链路标识
     */
    @Transactional
    public void delete(String clientId, long adminUid, String traceId) {
        Map<String, Object> before = detail(clientId);
        this.jdbcTemplate.update("DELETE FROM sys_client WHERE client_id = ?", clientId);
        this.auditService.record(adminUid, "client.delete", "client", clientId,
                before, Map.of(), traceId, true);
    }

    /**
     * 回调地址白名单非空校验——空白名单等于该客户端永远无法回调。
     *
     * @param redirectUris 回调白名单
     */
    private void requireUris(List<String> redirectUris) {
        if (redirectUris == null || redirectUris.isEmpty()) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID,
                    "回调地址白名单不得为空");
        }
    }

    /**
     * 列表 → JSON 数组字符串。
     *
     * @param values 值列表
     * @return JSON 数组
     */
    private String toJson(List<String> values) {
        try {
            return this.objectMapper.writeValueAsString(values == null ? List.of() : values);
        } catch (JsonProcessingException e) {
            throw new AdminBusinessException(BizCode.PARAM_INVALID, "地址白名单格式非法");
        }
    }
}
