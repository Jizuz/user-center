package com.user.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.SpyBean;

/**
 * 管理写操作审计测试（task 6.3 / 6.4；spec: user-center-admin「管理写操作强制审计留痕」）。
 *
 * <p>两条断言：
 * <ul>
 *   <li>管理写操作落一条审计条目（操作者 / 动作 / 目标 / before-after 摘要 / trace_id）；</li>
 *   <li><b>审计写入失败则阻断管理操作</b>并返回 50000——且变更不生效。</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminAuditTest extends AdminTestSupport {

    @SpyBean
    private AuditService auditService;

    @Test
    @DisplayName("管理写操作落审计条目（操作者 / 动作 / 目标 / 变更摘要 / trace_id）")
    void adminWriteOperationIsAudited() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);

        var result = mockMvc.perform(post("/admin/user/" + PLAIN_UID + "/disable")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Request-Id", "trace-audit-001"))
                .andReturn();
        assertThat(result.getResponse().getStatus()).isEqualTo(200);

        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT admin_uid, action, target_type, target_id, detail, trace_id, high_risk "
                        + "FROM sys_audit_log ORDER BY id DESC LIMIT 1");
        assertThat(rows).as("管理写操作须落审计条目").hasSize(1);
        Map<String, Object> row = rows.get(0);
        assertThat(((Number) row.get("admin_uid")).longValue())
                .as("审计须记录操作者")
                .isEqualTo(ADMIN_UID);
        assertThat(row.get("action")).isEqualTo("user.disable");
        assertThat(row.get("target_type")).isEqualTo("user");
        assertThat(row.get("target_id")).isEqualTo(String.valueOf(PLAIN_UID));
        assertThat(row.get("trace_id")).isEqualTo("trace-audit-001");
        JsonNode detail = objectMapper.readTree(String.valueOf(row.get("detail")));
        assertThat(detail.has("before")).as("须含变更前摘要").isTrue();
        assertThat(detail.has("after")).as("须含变更后摘要").isTrue();
        assertThat(detail.get("after").get("disabled").asInt())
                .as("变更后摘要须反映封禁结果")
                .isEqualTo(1);
    }

    @Test
    @DisplayName("审计写入失败：管理操作被拒绝（50000）且变更不生效")
    void auditWriteFailureBlocksAdminOperation() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);
        doThrow(new AuditWriteFailedException(new RuntimeException("审计表不可写")))
                .when(auditService).record(anyLong(), anyString(), anyString(), anyString(),
                        any(), any(), any(), anyBoolean());

        var result = mockMvc.perform(post("/admin/user/" + PLAIN_UID + "/disable")
                        .header("Authorization", "Bearer " + token))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(500);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("code").asInt())
                .as("审计落库失败须回 50000")
                .isEqualTo(50000);

        Integer disabled = jdbcTemplate.queryForObject(
                "SELECT disabled FROM sys_user WHERE id = ?", Integer.class, PLAIN_UID);
        assertThat(disabled)
                .as("审计写不进去，变更不得生效")
                .isEqualTo(0);
    }
}
