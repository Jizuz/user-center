package com.user.portal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import com.user.support.MySqlTestSupport;

/**
 * 门户 UI 外置（design §6.2「SSO 登录门户 /login（AS 登录页宿主）」）。
 *
 * <p>门户 UI 由前端仓托管（Station 的 {@code /login}）——AS 认证入口点须直接
 * 引导到该地址，而不是 AS 自己的 {@code /portal/login}。
 */
@SpringBootTest(properties = "user-center.portal-ui-url=http://localhost:5174/login")
@AutoConfigureMockMvc
class LoginPortalUiUrlTest extends MySqlTestSupport {

    @Autowired
    private MockMvc mockMvc;

    @Test
    @DisplayName("配置门户 UI 后：未登录访问授权端点被引导至门户 UI")
    void unauthenticatedRedirectsToPortalUi() throws Exception {
        var result = mockMvc.perform(get("/oauth/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "chatte")
                        .queryParam("redirect_uri", "http://localhost:5173/callback")
                        .queryParam("scope", "openid")
                        .queryParam("code_challenge",
                                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(302);
        assertThat(result.getResponse().getHeader("Location"))
                .as("须引导到门户 UI")
                .startsWith("http://localhost:5174/login");
    }
}
