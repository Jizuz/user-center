package com.user.admin;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * 管理面——审计查询（spec: user-center-admin「审计可按操作人与时间窗检索」）。
 */
@Service
public class AdminAuditService {

    private final JdbcTemplate jdbcTemplate;

    /**
     * 构造审计查询服务。
     *
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     */
    public AdminAuditService(@Qualifier("jdbcTemplate") JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * 按操作者 / 时间窗 / 高危标记检索审计条目。
     *
     * @param adminUid 操作者 uid（可空——空则不限）
     * @param from 起始时间（可空）
     * @param to 截止时间（可空）
     * @param highRisk 是否只看高危（可空——空则不限）
     * @param page 页码（从 1 起）
     * @param size 每页条数
     * @return 分页数据
     */
    public Map<String, Object> page(Long adminUid, String from, String to,
                                    Boolean highRisk, int page, int size) {
        int safeSize = Math.min(Math.max(size, 1), 200);
        int offset = Math.max(page - 1, 0) * safeSize;
        StringBuilder where = new StringBuilder(" WHERE 1 = 1");
        List<Object> args = new java.util.ArrayList<>();
        if (adminUid != null) {
            where.append(" AND admin_uid = ?");
            args.add(adminUid);
        }
        if (from != null && !from.isBlank()) {
            where.append(" AND gmt_create >= ?");
            args.add(from.trim());
        }
        if (to != null && !to.isBlank()) {
            where.append(" AND gmt_create <= ?");
            args.add(to.trim());
        }
        if (highRisk != null) {
            where.append(" AND high_risk = ?");
            args.add(highRisk ? 1 : 0);
        }
        Long total = this.jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_audit_log" + where, Long.class, args.toArray());
        args.add(safeSize);
        args.add(offset);
        List<Map<String, Object>> list = this.jdbcTemplate.queryForList(
                "SELECT id, admin_uid, action, target_type, target_id, detail, trace_id, "
                        + "high_risk, gmt_create FROM sys_audit_log" + where
                        + " ORDER BY id DESC LIMIT ? OFFSET ?",
                args.toArray());
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("total", total == null ? 0L : total);
        data.put("list", list);
        return data;
    }
}
