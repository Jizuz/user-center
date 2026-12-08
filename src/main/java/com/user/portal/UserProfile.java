package com.user.portal;

/**
 * 用户档案（令牌定制用）。
 *
 * @param uid 用户 id
 * @param mobile 登录账号
 * @param name 姓名
 * @param role 首要角色 code
 * @param mustChangePwd 首登强制改密标记（1＝须先改密）
 */
public record UserProfile(long uid, String mobile, String name, String role,
                          int mustChangePwd) {
}
