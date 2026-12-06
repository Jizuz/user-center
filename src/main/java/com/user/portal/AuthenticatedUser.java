package com.user.portal;

/**
 * 登录成功后的用户身份。
 *
 * @param uid 用户 id（数值——uid 连续性由迁移保证）
 * @param mobile 登录账号
 * @param name 姓名
 * @param role 首要角色 code（user / kb_admin / admin）
 * @param mustChangePassword 是否须强制改密（首登 / 重置后）
 */
public record AuthenticatedUser(
        long uid,
        String mobile,
        String name,
        String role,
        boolean mustChangePassword) implements java.io.Serializable {
}
