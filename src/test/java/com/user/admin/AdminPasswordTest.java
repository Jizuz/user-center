package com.user.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * 管理员首登强制改密测试（task 6.7 / 6.8；spec: user-center-admin「管理员首登强制改密」）。
 *
 * <p>关键点：拦截发生在**服务端**——携带未改密标记的管理员令牌发起管理写操作，
 * 即使前端放行，服务端也必须拒绝。
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminPasswordTest extends AdminTestSupport {

    @Test
    @DisplayName("未改密的管理员发起管理写操作：服务端拒绝且变更不生效")
    void adminWriteIsRejectedWhenPasswordChangeRequired() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);
        jdbcTemplate.update("UPDATE sys_user SET must_change_pwd = 1 WHERE id = ?", ADMIN_UID);

        var result = mockMvc.perform(post("/admin/user/" + PLAIN_UID + "/disable")
                        .header("Authorization", "Bearer " + token))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(403);
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("code").asInt())
                .as("未改密须回专属业务码")
                .isEqualTo(BizCode.PASSWORD_CHANGE_REQUIRED);

        Integer disabled = jdbcTemplate.queryForObject(
                "SELECT disabled FROM sys_user WHERE id = ?", Integer.class, PLAIN_UID);
        assertThat(disabled).as("被拒的管理操作不得生效").isEqualTo(0);
    }

    @Test
    @DisplayName("改密后可正常执行管理写操作")
    void adminWriteIsAllowedAfterPasswordChange() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);
        jdbcTemplate.update("UPDATE sys_user SET must_change_pwd = 1 WHERE id = ?", ADMIN_UID);

        var changed = mockMvc.perform(post("/admin/password/change")
                        .header("Authorization", "Bearer " + token)
                        .contentType("application/json")
                        .content("{\"oldPassword\":\"pass1234\",\"newPassword\":\"newPass1234\"}"))
                .andReturn();
        assertThat(changed.getResponse().getStatus())
                .as("改密须成功")
                .isEqualTo(200);

        Integer flag = jdbcTemplate.queryForObject(
                "SELECT must_change_pwd FROM sys_user WHERE id = ?", Integer.class, ADMIN_UID);
        assertThat(flag).as("改密后须清除强制改密标记").isEqualTo(0);

        var write = mockMvc.perform(post("/admin/user/" + PLAIN_UID + "/disable")
                        .header("Authorization", "Bearer " + token))
                .andReturn();
        assertThat(write.getResponse().getStatus())
                .as("改密后管理写操作须被受理")
                .isEqualTo(200);
    }

    @Test
    @DisplayName("改密须校验原口令：口令错则拒绝")
    void passwordChangeRequiresCorrectOldPassword() throws Exception {
        String token = accessTokenOf(ADMIN_MOBILE);
        jdbcTemplate.update("UPDATE sys_user SET must_change_pwd = 1 WHERE id = ?", ADMIN_UID);

        var result = mockMvc.perform(post("/admin/password/change")
                        .header("Authorization", "Bearer " + token)
                        .contentType("application/json")
                        .content("{\"oldPassword\":\"wrong-pass\",\"newPassword\":\"newPass1234\"}"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);
        Integer flag = jdbcTemplate.queryForObject(
                "SELECT must_change_pwd FROM sys_user WHERE id = ?", Integer.class, ADMIN_UID);
        assertThat(flag).as("原口令错则不得改密").isEqualTo(1);
    }
}
