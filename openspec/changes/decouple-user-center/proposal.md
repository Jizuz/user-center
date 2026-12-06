# Proposal

## Why

YiBot 内的身份域必须剥离为独立用户中心，当前实现有三个无法在 YiBot 内部消化的结构性问题：

1. **信任根泄漏面**：用户 access 令牌用对称密钥 HS256 签发，密钥 K 在网关路由 / DubheHub 控制面 / YiBot 三处同源——任一持钥方都能伪造任意用户的令牌，签发方与验证方无法分离；
2. **授权不可配置**：用户 scopes 硬编码在 `core/security.py:build_user_scopes()`，`kb_admin` 靠一次性脚本手工授予，全系统没有「谁是知识库管理员」的管理界面；新用户中心管理台（Station）落地后必须有一处可视化的角色 / scope / 客户端配置入口；
3. **登录体验割裂**：浏览器入口已有多个（Chatte 用户端、即将新建的 Station 管理台、未来的 HolaRAG 独立管理面），各自维护一套登录与 refresh 存储——需要一处全网唯一的登录入口与一次登录全线通行。

同时，现有双令牌设计（短时 access + GETDEL 原子轮换 refresh + jti 吊销黑名单）与 OAuth2/OIDC 标准语义几乎一一对应，协议化的增量成本集中在「授权码跳转 + 标准端点装配」，而 Spring Authorization Server（Spring 官方）提供零自研的协议实现。

**未上线、无生产数据**，因此不设灰度窗口、不做双写，终态一次切换——重登即恢复。

## What Changes

**平台侧新建**

- **本仓（user-center）承载**新建的用户中心服务（SpringBoot 3 + Java 17 + Nacos `dubhe-user-center`:18090 + Spring Authorization Server，多实例）：平台**唯一** OpenID Provider / Authorization Server——SSO 登录门户、授权码 + PKCE、令牌签发 / 续期轮换 / 吊销 / 登出、RBAC 与 scope 模板、封号与强制下线、管理审计；并按同仓 `design/全链路埋点指标监控技改.md` §6.3 **新建即带** Micrometer / skywalking java-agent / 事件 JSON 日志；
- 新建 **Station** 门户前端（React 19 + Vite + TypeScript，:5174）：SSO 登录门户（AS 授权页宿主）+ 用户中心管理台（用户 / 角色 / scope / 客户端 / 审计，内置 `admin/admin` 首登强制改密）。

**YiBot 剥离（BREAKING）**

- **BREAKING** 删除签发域：`POST /user/login`、`POST /user/token/refresh`、`POST /user/logout` 三个端点整体删除（被 `/oauth/*` 标准端点取代，**不留双轨**）；`GET /user/quota` 保留，拆出到 `api/routes/quota.py`（前缀仍 `/user`）；
- **BREAKING** 删除用户账本：`chatte.user` 表 DROP，`data/mysql/models/user.py`、`data/mysql/user_repository.py` 删除；数据迁至独立 `user` 库（`sys_*` 七表），`sys_user.id` 平移原 `user.id` 数值以保 **uid 连续性**（存量 session / Checkpointer / Redis 配额键不失效）；
- **BREAKING** access 令牌验签算法 HS256 → RS256：用户中心唯一持私钥并发布 JWKS；网关与 YiBot 仅持公钥本地离线验签。切换日旧 HS256 令牌全量作废（未上线无数据，重登即恢复，无并存窗口）；
- **BREAKING** 复核层瘦身：`api/deps/auth.py` 保留「网关身份采纳 + 本地验签 + jti 黑名单」骨架，**删除 DB 禁用复核**（不再依赖任何用户表）——封号即时性改由吊销链路承接（用户中心批量写 `auth:deny:{jti}`），语义等价；
- 保留不变：`AUTH_ENABLED` / `TRUST_GATEWAY_IDENTITY` / `AUTH_LEGACY_QUERY_COMPAT` 开关、网关头与令牌一致性防御、`X-User-Id` 采纳、legacy query 兼容回退与告警、`/user/quota` 与 `core/quota.py`（`quota:llm:*` 计量全部留 YiBot）。

**权限模型升级**

- RBAC + scope 模板：`sys_user → sys_user_role → sys_role → sys_role_scope → sys_scope(模板)`，模板逐条插值（**唯一允许占位符 `{uid}`**，其余 `{...}` 保存时拒绝，防模板注入）→ 去重 → access scopes；
- scopes 由**用户 RBAC** 决定而非 client 请求（client 请求 scope 仅作 `openid` 声明用）——防客户端伪造扩大授权；
- 三层生效策略：已签发 access 的 scopes 固化至 TTL 自然过期 / 续期时实时重算 / Station「强制下线」即时生效。

**DubheHub 网关（BREAKING 路由切换）**

- 新增 `/oauth/**`、`/.well-known/**`、`/portal/**` 直通限流路由（→ user-center）与 `/admin/**` auth + admin scope 路由；
- **BREAKING** 删除 `/user/login`、`/user/token/refresh`、`/user/logout` 路由；`/user/quota` upstream 不变；
- 用户路由验签 HS256 → RS256（JWKS / 静态公钥）；**agent-token 维持 HS256 + 密钥 K**——用户令牌与服务令牌两个签发权威不合并，OBO 委托链路判定逻辑不变。

**Chatte 前端（登录链路改造，业务调用零改动）**

- 登录改为 OIDC 授权码 + PKCE 跳转（新增 `/callback` 路由：校验 state 防 CSRF → `POST /oauth/token` → 存令牌 → 解码 id_token 取用户信息）；
- 续期端点改 `POST /oauth/token`（`grant_type=refresh_token`），**401 单飞续期骨架保留**、响应解析改标准 OAuth2 格式；
- 登出改 `POST /oauth/revoke` + 可选 `302 /oauth/logout`（全局联动）；
- 业务请求（对话 SSE / 配额 / KB 管理页）**零改动**：`Authorization: Bearer <access>` 与 `{code,msg,data,trace_id}` 解析不变。

**业务接口契约不变（明确不动）**

`/chat/*`、`/user/quota`、`/rag/*` 的 Bearer access 鉴权方式、claims 消费契约（`sub` / `uid` / `mobile` / `role` / `scopes` / `type` / `jti` / `iat` / `exp` 原样注入）、统一响应包装与业务码段（40101 / 40102 / 40103 / 40104 / 40105 / 42901 / 50000）全部零改动——变化的仅是登录 / 续期 / 登出三端点协议化为 OAuth2/OIDC 标准。

## Capabilities

### New Capabilities

- `oidc-user-center`: 用户中心作为平台唯一 OP/AS 的协议契约——授权码 + PKCE 授权、令牌签发与原子轮换、吊销与全局登出、JWKS 与发现端点、SSO 会话；
- `user-rbac-scope`: RBAC + scope 模板授权模型——角色到 scope 模板的绑定、模板插值规则、scopes 归属与三层生效策略；
- `user-center-admin`: 用户中心管理面——用户 / 角色 / scope / 客户端管理接口、强制下线与封号、管理审计与高危变更确认、首登强制改密；
- `sso-client-login`: 浏览器端 OIDC 登录链路契约——授权跳转与 PKCE、回调 state 校验、令牌存储、续期单飞、协议错误与业务错误分流；
- `user-token-verification`: 消费侧令牌验签契约——RS256 公钥 / JWKS 离线验签、kid 轮换、黑名单吊销复核、验签方不持任何可签发密钥。

### Modified Capabilities

- 无。`access-auth`（定义于在途变更 `prod-arch-refactor`）与 `gateway-identity`（定义于在途变更 `unify-gateway`）均为 **YiBot 仓** `openspec/changes/` 下的**在途**变更，其签发侧语义被本变更取代——签发与账本迁至用户中心、YiBot 转为 RS256 资源服务器。本变更以新增能力规格承载变更后契约（`user-token-verification` / `oidc-user-center`），待在途变更归档时按此对齐，**不**在本变更内对在途 delta 叠加 MODIFIED。

## Impact

- **本仓（user-center）代码**：新建工程——AS 装配（授权码 + PKCE / 令牌 / 吊销 / 登出 / JWKS / 发现）、`user` 库七表 Repository、RBAC scope 计算、管理接口与审计、登录门户、**新建即带**的可观测装配（Micrometer / java-agent / 事件 JSON 日志）；
- **YiBot 仓代码（跨仓）**：`core/security.py`（签发 / 轮换 / 密码哈希全删，仅留 RS256 验签 + 黑名单）、`api/routes/auth.py`（三端点删、quota 拆出）、`api/deps/auth.py`（去 DB 复核）、`data/mysql/models/user.py` + `data/mysql/user_repository.py`（删）、`schemas/auth_schema.py`（`LoginIn` / `RefreshIn` / `LogoutIn` 删）、`api/user.py` + `schemas/user_schema.py`（伪登录旧接口随账本下线）、`alembic/env.py` + `alembic/versions/*`（基线重置）、`config/settings.py`、`.env.example`、`main.py`（路由装配）；
- **YiBot 仓脚本（跨仓）**：`scripts/migrate_kb_admin.py`、`scripts/set_kb_admin.py`、`scripts/migrate_dedup_mobile.py`、`scripts/migrate_hash_pwd_report.py`（均绑定旧 `user` 表，随账本下线）；
- **YiBot 仓测试（跨仓）**：`tests/api/test_auth_routes.py`、`tests/core/test_security.py`（签发 / 轮换用例迁出）、`tests/core/test_security_gateway_align.py`（签发侧用例迁出）、`tests/data/test_password_migration.py`、`tests/scripts/test_migrate_dedup.py`（随账本下线）、`tests/api/test_deps_auth_gateway.py`（DB 复核用例改写）、`tests/config/test_settings.py`（密钥项变更）；
- **配置**：`.env` 的 `JWT_SECRET` / `JWT_REFRESH_SECRET` 删除，新增 `USER_CENTER_JWKS_URL`（或静态 `USER_CENTER_JWT_PUBLIC_KEY`）；MySQL 账号按库隔离（`chatte.*` / `user.*`）；
- **数据**：chatte 库 `user` 表 DROP + 迁移至 `user.sys_user`（`id` 平移保 uid 连续性）；alembic 版本链重置（新 0001 起算，仅 `session` / `session_message` / Checkpointer）；Redis 键空间拆分（`auth:refresh:{jti}` 迁用户中心、`auth:deny:{jti}` **键名不变**、`quota:llm:*` 留 YiBot）；
- **依赖**：验签公钥来源新增（JWKS URL 或静态公钥）——YiBot 仓 PyJWT 2.13.0 已具备 `PyJWKClient`（实测可用），无需新依赖；本仓（Java）为 RS256 签发与 JWKS 发布方，使用 Spring Authorization Server 自带 `JWKSource`；
- **跨仓库**：station（新建前端仓）、DubheHub（网关路由与验签算法）、Chatte（登录链路）、YiBot（剥离方删除与瘦身）；
- **测试基线口径**：签发域用例迁至用户中心 Java 侧承接，YiBot 全量用例数下降——回归基线按新口径声明（避免「基线下降 = 回归变弱」误判）。
