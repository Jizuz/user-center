-- 用户中心 user 库七表（技改方案 §5.1）
-- 身份五表（sys_user / sys_role / sys_scope / sys_role_scope / sys_user_role）
-- + OIDC 客户端注册（sys_client）+ 管理操作审计（sys_audit_log）

CREATE TABLE sys_user (
  id              BIGINT PRIMARY KEY AUTO_INCREMENT,
  mobile          VARCHAR(20)  NOT NULL COMMENT '登录账号（手机号或预置账号admin）',
  name            VARCHAR(200) NOT NULL DEFAULT '' COMMENT '用户姓名',
  hash_pwd        VARCHAR(200) NOT NULL COMMENT 'bcrypt 哈希（cost 12）',
  disabled        TINYINT      NOT NULL DEFAULT 0,
  must_change_pwd TINYINT      NOT NULL DEFAULT 0 COMMENT '首登/重置后强制改密',
  gmt_create      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  gmt_update      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  is_delete       TINYINT      NOT NULL DEFAULT 0,
  version         INT          NOT NULL DEFAULT 0,
  UNIQUE KEY uk_mobile (mobile)
) COMMENT '用户账本';

CREATE TABLE sys_role (
  id          BIGINT PRIMARY KEY AUTO_INCREMENT,
  code        VARCHAR(64)  NOT NULL,
  name        VARCHAR(128) NOT NULL,
  description VARCHAR(256) NOT NULL DEFAULT '',
  builtin     TINYINT      NOT NULL DEFAULT 0 COMMENT '内置角色（user/admin）不可删',
  UNIQUE KEY uk_code (code)
) COMMENT '角色';

CREATE TABLE sys_scope (
  id          BIGINT PRIMARY KEY AUTO_INCREMENT,
  template    VARCHAR(128) NOT NULL COMMENT 'scope 模板，如 rights:{uid}:read',
  description VARCHAR(256) NOT NULL DEFAULT '',
  high_risk   TINYINT      NOT NULL DEFAULT 0,
  enabled     TINYINT      NOT NULL DEFAULT 1,
  gmt_create  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  gmt_update  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uk_template (template)
) COMMENT 'scope 字典（Station 可配置）';

CREATE TABLE sys_role_scope (
  role_id  BIGINT NOT NULL,
  scope_id BIGINT NOT NULL,
  PRIMARY KEY (role_id, scope_id)
) COMMENT '角色-scope 绑定';

CREATE TABLE sys_user_role (
  user_id    BIGINT NOT NULL,
  role_id    BIGINT NOT NULL,
  gmt_expire DATETIME NULL COMMENT '过期时间（NULL=永久），临时授权',
  gmt_create DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, role_id)
) COMMENT '用户-角色绑定（签发时过滤过期）';

CREATE TABLE sys_client (
  id                    BIGINT PRIMARY KEY AUTO_INCREMENT,
  client_id             VARCHAR(64)   NOT NULL COMMENT 'OIDC 客户端标识（chatte/station/...）',
  client_name           VARCHAR(128)  NOT NULL,
  redirect_uris         VARCHAR(1024) NOT NULL COMMENT '精确白名单，JSON 数组',
  post_logout_uris      VARCHAR(1024) NOT NULL DEFAULT '[]',
  require_pkce          TINYINT       NOT NULL DEFAULT 1 COMMENT 'SPA 强制 PKCE',
  access_token_ttl_min  INT           NOT NULL DEFAULT 30,
  refresh_token_ttl_days INT           NOT NULL DEFAULT 7,
  enabled               TINYINT       NOT NULL DEFAULT 1,
  gmt_create            DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_client_id (client_id)
) COMMENT 'OIDC 客户端注册（Station 可配置）';

CREATE TABLE sys_audit_log (
  id          BIGINT PRIMARY KEY AUTO_INCREMENT,
  admin_uid   BIGINT      NOT NULL,
  action      VARCHAR(64) NOT NULL COMMENT 'user.disable / role.scope.update / client.create ...',
  target_type VARCHAR(32) NOT NULL,
  target_id   VARCHAR(64) NOT NULL,
  detail      JSON        NULL COMMENT 'before/after 摘要',
  trace_id    VARCHAR(64) NOT NULL DEFAULT '',
  gmt_create  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_admin_time (admin_uid, gmt_create)
) COMMENT '管理操作审计';
