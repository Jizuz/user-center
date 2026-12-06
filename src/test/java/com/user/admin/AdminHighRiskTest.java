package com.user.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * 高危变更与内置角色保护测试（task 6.5 / 6.6；spec: user-center-admin「高危变更需二次确认」）。
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminHighRiskTest extends AdminTestSupport {

    @Test
    @DisplayName("scope 字典变更未二次确认：被拒且不落库")
    void scopeChangeWithoutConfirmationIsRejected() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);

        var result = mockMvc.perform(post("/admin/scope")
                        .header("Authorization", "Bearer " + token)
                        .contentType("application/json")
                        .content("{\"template\":\"risk:test:read\",\"description\":\"高危测试\"}"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(409);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("code").asInt())
                .as("未二次确认须回业务码")
                .isEqualTo(BizCode.HIGH_RISK_UNCONFIRMED);

        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_scope WHERE template = ?", Integer.class, "risk:test:read");
        assertThat(count).as("未确认的高危变更不得落库").isZero();
    }

    @Test
    @DisplayName("scope 字典变更已二次确认：生效且审计标记 high_risk")
    void confirmedScopeChangeIsAuditedAsHighRisk() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);

        var result = mockMvc.perform(post("/admin/scope")
                        .header("Authorization", "Bearer " + token)
                        .contentType("application/json")
                        .content("{\"template\":\"risk:test:read\",\"description\":\"高危测试\","
                                + "\"confirm\":true}"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);

        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT action, high_risk FROM sys_audit_log ORDER BY id DESC LIMIT 1");
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0).get("action")).isEqualTo("scope.create");
        assertThat(((Number) rows.get(0).get("high_risk")).intValue())
                .as("scope 字典变更须标记为高危审计")
                .isEqualTo(1);
    }

    @Test
    @DisplayName("客户端回调地址变更：审计标记 high_risk")
    void clientRedirectUriChangeIsAuditedAsHighRisk() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);

        var created = mockMvc.perform(post("/admin/client")
                        .header("Authorization", "Bearer " + token)
                        .contentType("application/json")
                        .content("{\"clientId\":\"probe\",\"clientName\":\"探针客户端\","
                                + "\"redirectUris\":[\"http://localhost:5173/cb\"]}"))
                .andReturn();
        assertThat(created.getResponse().getStatus()).isEqualTo(200);

        var updated = mockMvc.perform(put("/admin/client/probe")
                        .header("Authorization", "Bearer " + token)
                        .contentType("application/json")
                        .content("{\"redirectUris\":[\"http://localhost:5173/cb\","
                                + "\"http://localhost:5173/cb2\"]}"))
                .andReturn();
        assertThat(updated.getResponse().getStatus()).isEqualTo(200);

        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT action, high_risk FROM sys_audit_log ORDER BY id DESC LIMIT 1");
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0).get("action")).isEqualTo("client.update");
        assertThat(((Number) rows.get(0).get("high_risk")).intValue())
                .as("客户端回调地址变更须标记为高危审计")
                .isEqualTo(1);
    }

    @Test
    @DisplayName("内置角色删除：被拒且角色仍在")
    void builtinRoleCannotBeDeleted() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);
        Long builtinRoleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, "admin");

        var result = mockMvc.perform(delete("/admin/role/" + builtinRoleId)
                        .header("Authorization", "Bearer " + token))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        Integer count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_role WHERE id = ?", Integer.class, builtinRoleId);
        assertThat(count).as("内置角色不得被删除").isEqualTo(1);
    }

    @Test
    @DisplayName("高危审计条目可按 high_risk 检索")
    void highRiskAuditEntriesAreRetrievable() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);
        mockMvc.perform(post("/admin/scope")
                .header("Authorization", "Bearer " + token)
                .contentType("application/json")
                .content("{\"template\":\"risk:find:read\",\"confirm\":true}"))
                .andReturn();

        var result = mockMvc.perform(get("/admin/audit/page")
                        .header("Authorization", "Bearer " + token)
                        .queryParam("highRisk", "true"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        JsonNode list = body.get("data").get("list");
        assertThat(list.size()).as("须能按 high_risk 检索出高危条目").isGreaterThan(0);
        for (JsonNode item : list) {
            assertThat(item.get("high_risk").asInt()).isEqualTo(1);
        }
    }
}
