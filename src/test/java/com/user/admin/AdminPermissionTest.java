package com.user.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * 管理接口权限判定与响应包装测试（task 6.1 / 6.2；spec: user-center-admin「管理操作按管理权限判定」）。
 *
 * <p>三条断言：
 * <ul>
 *   <li>持有普通用户授权的调用方请求管理接口 → 被拒；</li>
 *   <li>持有对应管理 scope 的调用方 → 受理，且响应套 {@code {code,msg,data,trace_id}} 业务包装；</li>
 *   <li>协议端点（{@code /oauth/*}）<b>不</b>套业务包装——标准格式即契约。</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminPermissionTest extends AdminTestSupport {

    @Test
    @DisplayName("无管理 scope 的调用方请求管理接口：被拒")
    void callerWithoutAdminScopeIsRejected() throws Exception {
        String token = accessTokenOf(PLAIN_MOBILE);

        var result = mockMvc.perform(get("/admin/user/page")
                        .header("Authorization", "Bearer " + token))
                .andReturn();

        assertThat(result.getResponse().getStatus())
                .as("普通用户授权不得调用管理接口")
                .isEqualTo(403);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("code").asInt())
                .as("拒绝须回业务码（管理权限不足）")
                .isEqualTo(BizCode.FORBIDDEN);
    }

    @Test
    @DisplayName("具备对应管理 scope 的调用方：受理并返回业务包装")
    void callerWithAdminScopeIsAcceptedAndWrapped() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);

        var result = mockMvc.perform(get("/admin/user/page")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Request-Id", "trace-admin-001"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.has("code")).as("管理接口须套业务包装").isTrue();
        assertThat(body.has("msg")).isTrue();
        assertThat(body.has("data")).isTrue();
        assertThat(body.has("trace_id")).isTrue();
        assertThat(body.get("code").asInt()).as("成功业务码").isEqualTo(0);
        assertThat(body.get("trace_id").asText())
                .as("trace_id 须透传上游注入值")
                .isEqualTo("trace-admin-001");
    }

    @Test
    @DisplayName("协议端点不套业务包装（标准格式即契约）")
    void protocolEndpointsAreNotWrapped() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);

        var result = mockMvc.perform(post(TOKEN_PATH)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", "invalid")
                        .param("client_id", "chatte")
                        .param("client_secret", CLIENT_SECRET))
                .andReturn();

        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.has("code"))
                .as("协议端点须返回 RFC 6749 标准错误体，不得混入业务包装")
                .isFalse();
        assertThat(body.has("msg")).isFalse();
        assertThat(token).isNotBlank();
    }
}
