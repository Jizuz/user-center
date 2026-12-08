package com.user.portal;

import java.util.List;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 用户账号服务（spec: oidc-user-center「登录即注册语义与统一失败口径」；design §6.2）。
 *
 * <p>语义从 YiBot 原样迁入：
 * <ul>
 *   <li><b>登录即注册</b>——手机号未命中即建户（姓名 {@code 用户{mobile后4位}}）；</li>
 *   <li><b>统一失败口径</b>——已存在账号口错 / 账号被封禁，一律
 *       {@link BadCredentialsException}（业务码 40105，提示「手机号或密码错误」），不区分原因；</li>
 *   <li>口令 bcrypt cost 12 存储，明文不落库。</li>
 * </ul>
 */
@Service
public class UserAccountService {

    /** 可自助注册的账号格式：11 位手机号。 */
    private static final java.util.regex.Pattern MOBILE_PATTERN =
            java.util.regex.Pattern.compile("^1\\d{10}$");

    /** 首要角色默认值（无绑定时的兜底）。 */
    private static final String DEFAULT_ROLE = "user";

    /** 内置管理员账号。 */
    private static final String ADMIN_MOBILE = "admin";

    private final JdbcTemplate jdbcTemplate;
    private final PasswordEncoder passwordEncoder;

    /**
     * 构造账号服务。
     *
     * @param jdbcTemplate 应用账号 JDBC 模板（仅 user.* 权限）
     * @param passwordEncoder 口令编码器（bcrypt cost 12）
     */
    public UserAccountService(
            @Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate,
            PasswordEncoder passwordEncoder) {
        this.jdbcTemplate = jdbcTemplate;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * 登录（登录即注册）。
     *
     * @param mobile 登录账号
     * @param password 明文口令
     * @return 登录成功后的身份
     * @throws BadCredentialsException 口令错误 / 账号封禁（统一口径）
     */
    @Transactional
    public AuthenticatedUser authenticateOrRegister(String mobile, String password) {
        List<java.util.Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT id, mobile, name, hash_pwd, disabled, must_change_pwd FROM sys_user "
                        + "WHERE mobile = ? AND is_delete = 0", mobile);

        if (rows.isEmpty()) {
            return register(mobile, password);
        }

        java.util.Map<String, Object> row = rows.get(0);
        long uid = ((Number) row.get("id")).longValue();
        boolean disabled = row.get("disabled") != null
                && ((Number) row.get("disabled")).intValue() != 0;
        String hash = (String) row.get("hash_pwd");

        // 封禁与口错统一口径——不泄漏账号状态
        if (disabled || hash == null || hash.isBlank() || !passwordEncoder.matches(password, hash)) {
            throw new BadCredentialsException();
        }

        return new AuthenticatedUser(
                uid,
                (String) row.get("mobile"),
                (String) row.get("name"),
                primaryRole(uid),
                row.get("must_change_pwd") != null
                        && ((Number) row.get("must_change_pwd")).intValue() != 0);
    }

    /**
     * 建户（登录即注册）。
     *
     * @param mobile 登录账号
     * @param password 明文口令
     * @return 新建账号的身份
     */
    private AuthenticatedUser register(String mobile, String password) {
        // 登录即注册**仅对手机号开放**——否则任意字符串都会成为新账号；
        // 非手机号标识（如系统内置账号 admin）须已登记才能登录。
        if (!MOBILE_PATTERN.matcher(mobile).matches()) {
            throw new InvalidAccountException();
        }
        String name = "用户" + mobile.substring(Math.max(0, mobile.length() - 4));
        jdbcTemplate.update(
                "INSERT INTO sys_user (mobile, name, hash_pwd, disabled, must_change_pwd) "
                        + "VALUES (?, ?, ?, 0, ?) "
                        + "ON DUPLICATE KEY UPDATE id = id",
                mobile, name, passwordEncoder.encode(password),
                ADMIN_MOBILE.equals(mobile) ? 1 : 0);

        Long uid = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_user WHERE mobile = ?", Long.class, mobile);
        bindDefaultRole(uid);
        return new AuthenticatedUser(uid, mobile, name, primaryRole(uid), false);
    }

    /**
     * 绑定默认角色（普通用户）。
     *
     * @param uid 用户 id
     */
    private void bindDefaultRole(long uid) {
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, DEFAULT_ROLE);
        jdbcTemplate.update(
                "INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?) "
                        + "ON DUPLICATE KEY UPDATE role_id = role_id",
                uid, roleId);
    }

    /**
     * 取用户档案（令牌定制用）。
     *
     * @param uid 用户 id
     * @return 档案；用户不存在时返回 {@code null}
     */
    public UserProfile profileOf(long uid) {
        List<java.util.Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT id, mobile, name, must_change_pwd FROM sys_user "
                        + "WHERE id = ? AND is_delete = 0", uid);
        if (rows.isEmpty()) {
            return null;
        }
        java.util.Map<String, Object> row = rows.get(0);
        return new UserProfile(
                ((Number) row.get("id")).longValue(),
                (String) row.get("mobile"),
                (String) row.get("name"),
                primaryRole(uid),
                ((Number) row.get("must_change_pwd")).intValue());
    }

    /**
     * 取首要角色 code（未绑定时返回普通用户）。
     *
     * @param uid 用户 id
     * @return 角色 code
     */
    public String primaryRole(long uid) {
        List<String> roles = jdbcTemplate.queryForList(
                "SELECT r.code FROM sys_role r JOIN sys_user_role ur ON ur.role_id = r.id "
                        + "WHERE ur.user_id = ? AND (ur.gmt_expire IS NULL OR ur.gmt_expire > NOW()) "
                        + "ORDER BY CASE r.code WHEN 'admin' THEN 3 WHEN 'kb_admin' THEN 2 ELSE 1 END DESC, "
                        + "r.id ASC",
                String.class, uid);
        return roles.isEmpty() ? DEFAULT_ROLE : roles.get(0);
    }
}
