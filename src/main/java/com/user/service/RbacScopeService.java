package com.user.service;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * RBAC scope 计算（spec: user-rbac-scope；design §4.4）。
 *
 * <p>链路：{@code 用户 → 角色 → scope 模板 → 逐条插值 → 去重 → 访问令牌 scopes}。
 *
 * <p>三条硬规则：
 * <ol>
 *   <li><b>插值仅认 {@code {uid}} 字面量</b>——其余 {@code {...}} 在保存时即拒绝（模板注入防护）；</li>
 *   <li><b>scopes 由用户 RBAC 决定</b>，不由客户端请求决定（防客户端伪造扩大授权）；</li>
 *   <li>停用的模板与已过期的角色绑定不参与签发。</li>
 * </ol>
 */
@Service
public class RbacScopeService {

    /** 唯一允许的占位符。 */
    public static final String UID_PLACEHOLDER = "{uid}";

    /** 模板中的占位符形态（用于识别「非法占位符」）。 */
    private static final Pattern PLACEHOLDER_PATTERN = Pattern.compile("\\{[^{}]*}");

    /** 含 uid 占位符的模板形态。 */
    private static final Pattern UID_PLACEHOLDER_PATTERN =
            Pattern.compile("\\{" + "uid" + "\\}");

    private final JdbcTemplate jdbcTemplate;

    /**
     * 构造 RBAC scope 服务。
     *
     * @param jdbcTemplate 应用账号 JDBC 模板（仅 user.* 权限）
     */
    public RbacScopeService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * 计算用户的 scope 集合。
     *
     * @param uid 用户 id
     * @return 插值去重后的 scope 集合（保持稳定顺序）
     */
    public List<String> scopesFor(long uid) {
        List<String> templates = jdbcTemplate.queryForList(
                "SELECT DISTINCT s.template FROM sys_scope s "
                        + "JOIN sys_role_scope rs ON rs.scope_id = s.id "
                        + "JOIN sys_user_role ur ON ur.role_id = rs.role_id "
                        + "WHERE ur.user_id = ? "
                        + "AND (ur.gmt_expire IS NULL OR ur.gmt_expire > NOW()) "
                        + "AND s.enabled = 1",
                String.class, uid);

        Set<String> scopes = new LinkedHashSet<>();
        for (String template : templates) {
            scopes.add(interpolate(template, uid));
        }
        // 用 ArrayList 而非 List.copyOf——后者是不可变实现类，
        // 随访问令牌存入共享授权库时 Jackson 无法还原（不在安全白名单内）
        return new java.util.ArrayList<>(scopes);
    }

    /**
     * 校验 scope 模板（占位符白名单）。
     *
     * @param template 模板
     * @return 原模板（合法时）
     * @throws IllegalArgumentException 含非法占位符
     */
    public String validateTemplate(String template) {
        if (template == null || template.isBlank()) {
            throw new IllegalArgumentException("scope 模板不得为空");
        }
        Matcher matcher = PLACEHOLDER_PATTERN.matcher(template);
        while (matcher.find()) {
            String placeholder = matcher.group();
            if (!UID_PLACEHOLDER_PATTERN.matcher(placeholder).matches()) {
                // 只允许 {uid}——其余占位符一律拒绝（防模板注入）
                throw new IllegalArgumentException(
                        "scope 模板含非法占位符：" + placeholder + "（仅允许 " + UID_PLACEHOLDER + "）");
            }
        }
        // 未闭合的花括号也算非法
        if (template.indexOf('{') >= 0 && !template.matches(".*\\{[^{}]*\\}.*")
                && !template.contains(UID_PLACEHOLDER)) {
            throw new IllegalArgumentException("scope 模板含非法占位符（仅允许 " + UID_PLACEHOLDER + "）");
        }
        return template;
    }

    /**
     * 模板插值：把 {@code {uid}} 替换为用户 id。
     *
     * @param template 模板
     * @param uid 用户 id
     * @return 插值结果
     */
    public String interpolate(String template, long uid) {
        return template.replace(UID_PLACEHOLDER, String.valueOf(uid));
    }
}
