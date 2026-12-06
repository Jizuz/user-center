package com.user.admin;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import com.user.api.ApiResponse;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 管理面——管理员改密接口（spec: user-center-admin「管理员首登强制改密」）。
 *
 * <p>权限：登录即可（仅限改自己的口令）；首登强制改密与日常改密同走此口。
 */
@RestController
@RequestMapping("/admin/password")
public class AdminPasswordController {

    private final AdminPasswordService passwordService;

    /**
     * 构造改密控制器。
     *
     * @param passwordService 改密服务
     */
    public AdminPasswordController(AdminPasswordService passwordService) {
        this.passwordService = passwordService;
    }

    /**
     * 修改自身口令。
     *
     * @param body 请求体（原口令 / 新口令）
     * @param jwt 调用者令牌
     * @param request 当前请求
     * @return 业务包装响应
     */
    @PostMapping("/change")
    public Map<String, Object> change(@RequestBody PasswordBody body,
                                      @AuthenticationPrincipal Jwt jwt,
                                      HttpServletRequest request) {
        long uid = Long.parseLong(jwt.getSubject());
        this.passwordService.change(uid, body.oldPassword(), body.newPassword(),
                ApiResponse.traceId(request));
        return ApiResponse.ok(Map.of("uid", uid, "must_change_pwd", 0), request);
    }

    /**
     * 改密请求体。
     *
     * @param oldPassword 原口令
     * @param newPassword 新口令
     */
    public record PasswordBody(String oldPassword, String newPassword) {
    }
}
