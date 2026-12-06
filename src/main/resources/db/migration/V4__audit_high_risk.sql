-- 审计条目补「高危变更」标记（spec: user-center-admin「高危变更需二次确认」）
--
-- 高危变更（scope 字典增删改 / 客户端注册与回调地址变更）的审计条目须可按 high_risk 检索，
-- 与普通管理写操作的审计条目区分开——安全审计方按此筛出高危操作逐条复核。
ALTER TABLE sys_audit_log
    ADD COLUMN high_risk TINYINT NOT NULL DEFAULT 0 COMMENT '高危变更标记（scope 字典 / 客户端回调地址等）';

CREATE INDEX idx_audit_high_risk ON sys_audit_log (high_risk, gmt_create);
