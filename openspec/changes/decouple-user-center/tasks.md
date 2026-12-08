# Tasks

> **TDD 强制纪律**（`.clinerules/testing.md`）：每个实现类任务前必须先有对应的**失败测试**，且须确认失败原因正确（因「实现不存在」而失败，而非语法 / 导入错误），再写实现转绿。任务完成即勾选。
> **归属标注**：`[user-center]` **本仓交付** · `[YiBot]` 剥离方仓（跨仓） · `[DubheHub]` 网关仓（跨仓） · `[Chatte]` 前端仓（跨仓） · `[Station]` 新建前端仓（跨仓）。本仓的 spec 与 task 落 user-center 仓（建设方交付主体），跨仓任务在本仓仅做**契约对齐与验收**，各自仓内独立实施。
> 任务粒度适合单 PR；每条任务写明**验证方式**。

## 1. user-center 骨架、Spring Authorization Server 装配与可观测基座

- [x] 1.1 `[user-center]` 新建 SpringBoot 3 + Java 17 工程（`dubhe-user-center` 服务名、:18090、Nacos discovery 注册、MySQL `user` 库数据源、Redis 数据源）并验证：`./mvnw test` 可运行且 Nacos 启动健康检查通过
- [x] 1.2 `[user-center]` **【红】** 编写 AS 装配测试：授权端点仅接受 `response_type=code`、强制 PKCE S256、`redirect_uri` 精确匹配白名单、不在白名单时拒绝；运行确认失败原因正确（实现不存在）
- [x] 1.3 `[user-center]` 实现 AS 装配（授权码 + PKCE + 客户端注册走 `sys_client` 表）使 1.2 转绿，并验证 `./mvnw test` 全绿
- [x] 1.4 `[user-center]` **【红】** 编写发现端点测试：`/.well-known/openid-configuration` 与 `/.well-known/jwks.json` 返回正确元数据与公钥集；运行确认失败原因正确
- [x] 1.5 `[user-center]` 实现发现端点与 JWKS 发布（双 `kid` 并存支持轮换）使 1.4 转绿，并验证 `./mvnw test` 全绿
- [x] 1.6 `[user-center]` **【红】** 编写可观测装配测试：Micrometer + actuator 暴露 `/metrics`（含 JVM / HTTP 指标）、登录 / 令牌 / 管理操作事件按 `{event, trace_id}` JSON schema 输出并携带 trace_id；运行确认失败原因正确
- [x] 1.7 `[user-center]` 实现可观测装配（Micrometer + actuator `/metrics`、SkyWalking java-agent 启动参数、事件 JSON 日志对齐 YiBot schema）使 1.6 转绿，并验证 `./mvnw test` 全绿且 `/metrics` 可被 veritas 抓取（依据 `design/全链路埋点指标监控技改.md` §6.3「新建即带」）

## 2. user 库 schema、种子与迁移脚本

- [x] 2.1 `[user-center]` 按 design §存储设计 建 `user` 库七表（`sys_user` / `sys_role` / `sys_scope` / `sys_role_scope` / `sys_user_role` / `sys_client` / `sys_audit_log`）并验证：MySQL 账号 `dubhe_user_center` 仅授 `user.*`，Doris 无关用户直连 `chatte` 库被拒
- [x] 2.2 `[user-center]` **【红】** 编写种子幂等测试：角色 `user` / `kb_admin` / `admin` 的 scope 模板集合、客户端 `chatte` / `station` 的 redirect 白名单与 PKCE 开关、`admin` 用户 `must_change_pwd=1`，重复执行结果一致；运行确认失败原因正确
- [x] 2.3 `[user-center]` 实现种子脚本使 2.2 转绿，并验证：重复执行无报错且种子数据与 design §存储设计 逐项一致
- [x] 2.4 `[user-center]` **【红】** 编写数据迁移测试：`chatte.user` 每行迁入 `user.sys_user` 时 **id 数值平移**（保 uid 连续性）、`kb_admin=1` → 绑 `kb_admin` 角色否则绑 `user` 角色、重复执行幂等；运行确认失败原因正确
- [x] 2.5 `[user-center]` 实现迁移脚本（`INSERT ... ON CONFLICT(mobile) UPDATE`）使 2.4 转绿，并验证：`sys_user.id` 与原 `user.id` 逐行相等
- [x] 2.6 `[user-center]` **【红】** 编写 bcrypt 跨语言校验测试：用 Python `bcrypt` 生成的 `$2b$` 哈希能被 Java `BCryptPasswordEncoder` 校验通过；运行确认失败原因正确
- [x] 2.7 `[user-center]` 实现 / 调整哈希编码器兼容 `$2a$`/`$2b$` 使 2.6 转绿，并验证：一条**真实迁移样本哈希**跨语言校验通过（design D7）
- [x] 2.8 `[user-center]` **【红】** 编写 `sys_client` 仓储测试：客户端自表读取、`redirect_uris` 精确白名单、`require_pkce` 生效、`enabled=0` 的客户端被拒；运行确认失败原因正确
- [x] 2.9 `[user-center]` 实现 JDBC `RegisteredClientRepository`（读 `sys_client` 表）使 2.8 转绿，**替换任务 1.3 的内存仓储兜底**，并验证：AS 实际装载的客户端来自 `sys_client` 表

## 3. 用户中心登录门户与登录即注册

- [x] 3.1 `[user-center]` **【红】** 编写登录门户测试：未注册手机号提交凭据 → 建户并登录；已存在账号密码错 → 统一「手机号或密码错误」口径（不区分账号存在性）；已封禁账号 → 拒绝登录；运行确认失败原因正确
- [x] 3.2 `[user-center]` 实现密码登录过滤器 + 登录即注册（bcrypt cost 12，AS 会话写 Redis）使 3.1 转绿，并验证：统一失败口径无「账号存在 / 不存在」差异
- [x] 3.3 `[user-center]` **【红】** 编写 SSO 会话测试：会话有效期内二次授权静默发码免密；会话销毁后需重新认证；授权在实例 A 发起、令牌在实例 B 兑换成功（多实例会话一致）；运行确认失败原因正确
- [x] 3.4 `[user-center]` 实现 Spring Session Redis 会话共享使 3.3 转绿，并验证：双实例下 SSO 免密与跨实例兑换均通过

## 4. 令牌定制器与 RBAC scope 签发

- [x] 4.1 `[user-center]` **【红】** 编写 access 令牌定制器测试：claims 恰含 `sub`(=uid 字符串) / `uid` / `mobile` / `role` / `scopes`(数组) / `type=access` / `jti` / `iat` / `exp`(30min)，签名算法为 RS256；运行确认失败原因正确
- [x] 4.2 `[user-center]` 实现令牌定制器（标准 claims 上原样注入既有声明集）使 4.1 转绿，并验证：claims 集合与 design §D2 逐项一致（消费契约零变化）
- [x] 4.3 `[user-center]` **【红】** 编写 RBAC scope 计算测试：角色模板逐条插值（仅 `{uid}` 占位符）、含其它占位符的模板被拒、插值后去重、多角色取并集、无角色则 scope 为空、`kb_admin` 额外含 `kb:*:write`；运行确认失败原因正确
- [x] 4.4 `[user-center]` 实现 RBAC scope 计算（`{uid}` 插值 + 去重 + 模板注入防护）使 4.3 转绿，并验证：普通用户 scope 集合与现状 `build_user_scopes()` 基线逐项一致
- [x] 4.5 `[user-center]` **【红】** 编写 scopes 归属测试：客户端申请超出用户授权的 scope 被忽略、申请已授予的 scope 被授予；运行确认失败原因正确
- [x] 4.6 `[user-center]` 实现「scopes 由用户 RBAC 决定、client 请求仅作 `openid` 声明」使 4.5 转绿，并验证：客户端无法扩大授权
- [x] 4.7 `[user-center]` **【红】** 编写 id_token 定制器测试：`iss` / `sub`(=uid) / `aud`(=client_id) / `name` / `preferred_username`(=mobile) / 自定义 `role`；运行确认失败原因正确
- [x] 4.8 `[user-center]` 实现 id_token 定制器使 4.7 转绿，并验证：`scope` 含 `openid` 时随标准响应附带 id_token

## 5. refresh 原子轮换、吊销与强制下线

- [x] 5.1 `[user-center]` **【红】** 编写 refresh 轮换测试：有效 refresh 兑换成功且旧 refresh 即刻作废；已轮换 / 已吊销的 refresh 兑换被拒；并发兑换同一 refresh **仅一次成功**、其余 `invalid_grant`；运行确认失败原因正确
- [x] 5.2 `[user-center]` 实现 refresh 白名单 GETDEL 原子轮换（`auth:refresh:{jti}`，TTL 7d）使 5.1 转绿，并验证：多实例并发轮换测试全绿
- [x] 5.3 `[user-center]` **【红】** 编写吊销测试：`/oauth/revoke` 后 access 被拒（`auth:deny:{jti}`，TTL=剩余有效期）、refresh 白名单被删；运行确认失败原因正确
- [x] 5.4 `[user-center]` 实现 `/oauth/revoke`（RFC 7009）使 5.3 转绿，并验证：`deny` 键 TTL 等于令牌剩余有效期
- [x] 5.5 `[user-center]` **【红】** 编写强制下线 / 封号测试：全部活跃 jti 进 deny 黑名单、refresh 白名单删除、AS 会话销毁、封禁用户无法登录；运行确认失败原因正确
- [x] 5.6 `[user-center]` 实现强制下线与封号（遍历 `auth:user_tokens:{uid}` 逐个校验后吊销）使 5.5 转绿，并验证：强制下线后该用户旧令牌即刻不可用
- [x] 5.7 `[user-center]` **【红】** 编写 RP-initiated 登出测试：`/oauth/logout` 销毁 AS 会话且 `post_logout_redirect_uri` 需在白名单内（不在则拒绝跳转）；运行确认失败原因正确
- [x] 5.8 `[user-center]` 实现 `/oauth/logout` 使 5.7 转绿，并验证：登出后其它入口需重新认证

## 6. 用户中心管理接口与审计

- [x] 6.1 `[user-center]` **【红】** 编写管理接口权限测试：无 admin scope 被拒、具备对应 scope 放行；响应为 `{code,msg,data,trace_id}` 业务包装；运行确认失败原因正确
- [x] 6.2 `[user-center]` 实现 `/admin/**` 管理接口（用户 / 角色 / scope / 客户端）与管理权限判定使 6.1 转绿，并验证：协议端点（`/oauth/*`）**不**套业务包装
- [x] 6.3 `[user-center]` **【红】** 编写审计测试：全部管理写操作落 `sys_audit_log`（操作者 / 动作 / 目标 / before-after 摘要 / trace_id）、**审计落库失败则阻断管理操作**并返回 `50000`；运行确认失败原因正确
- [x] 6.4 `[user-center]` 实现审计写入（失败阻断语义）使 6.3 转绿，并验证：人为制造审计写入失败时管理操作被拒绝且无变更生效
- [x] 6.5 `[user-center]` **【红】** 编写高危变更测试：scope 字典增删改需二次确认且审计标记 `high_risk`；客户端注册 / redirect_uri 变更同审计；内置角色删除被拒；运行确认失败原因正确
- [x] 6.6 `[user-center]` 实现高危确认与内置角色保护使 6.5 转绿，并验证：高危审计条目可按 `high_risk` 检索
- [x] 6.7 `[user-center]` **【红】** 编写首登强制改密测试：`must_change_pwd=1` 的令牌被服务端拒绝 `/admin/**` 写操作、改密后可执行；运行确认失败原因正确
- [x] 6.8 `[user-center]` 实现 `POST /admin/password/change` 与服务端强制改密拦截使 6.7 转绿，并验证：拦截发生在服务端而非仅前端引导

## 7. YiBot：RS256 公钥验签（core/security.py 瘦身）

- [x] 7.1 `[YiBot]` **【红】** 编写 RS256 验签测试：RS256 令牌验签通过并解出 `sub/uid/mobile/role/scopes/type/jti`；签名无效 → `TOKEN_INVALID`(40103)；过期 → `TOKEN_EXPIRED`(40102)；算法不在白名单（如 HS256）被拒；运行确认失败原因正确
- [x] 7.2 `[YiBot]` 实现 `core/security.py` 的 RS256 公钥验签（`algorithms=["RS256"]` 显式白名单，公钥来自 JWKS 拉取缓存或静态公钥）使 7.1 转绿，并验证：`pytest tests/core/test_security.py` 全绿
- [x] 7.3 `[YiBot]` **【红】** 编写 JWKS 缓存与 kid 轮换测试：缓存生效不重复拉取；轮换后新令牌用新 kid 验签通过；轮换前旧令牌在有效期内仍可验签；运行确认失败原因正确
- [x] 7.4 `[YiBot]` 实现 JWKS 公钥缓存与按 kid 匹配使 7.3 转绿，并验证：PyJWT `PyJWKClient` 路径与静态公钥路径两条用例均通过
- [x] 7.5 `[YiBot]` **【红】** 编写黑名单吊销复核测试：已吊销（`auth:deny:{jti}`）令牌被拒 → `TOKEN_REVOKED`(40104)；未吊销令牌复核通过；运行确认失败原因正确
- [x] 7.6 `[YiBot]` 保留 `deny_key()` 实现与复核逻辑使 7.5 转绿，并验证：`auth:deny:{jti}` **键名零改动**
- [x] 7.7 `[YiBot]` **【红】** 编写配置项测试：`JWT_SECRET` / `JWT_REFRESH_SECRET` 不再是必需配置，新增 `USER_CENTER_JWKS_URL`（或 `USER_CENTER_JWT_PUBLIC_KEY`）；运行确认失败原因正确
- [x] 7.8 `[YiBot]` 调整 `config/settings.py` 与 `.env.example` 使 7.7 转绿，并验证：`pytest tests/config/test_settings.py` 全绿
- [x] 7.9 `[YiBot]` 删除 `core/security.py` 的签发域函数（`build_user_scopes` / `issue_token_pair` / `issue_access_only` / `rotate_refresh` / `refresh_key` / `_issue` / `hash_password` / `verify_password` / `decode_refresh_uid`）并验证：`grep -rn "build_user_scopes\|issue_token_pair\|rotate_refresh\|hash_password" --include="*.py" .` 归零（文档存档除外）且 `pytest tests/core` 全绿

## 8. YiBot：复核层瘦身（api/deps/auth.py）

- [x] 8.1 `[YiBot]` **【红】** 编写「复核层不依赖用户表」测试：删表后复核链路（网关身份头采纳 → 本地验签 → 黑名单 → 一致性防御）仍工作，且**不查询**用户库；运行确认失败原因正确
- [x] 8.2 `[YiBot]` 删除 `api/deps/auth.py` 的 DB 禁用复核与 `user_repository` 导入使 8.1 转绿，并验证：`grep -rn "user_repository" api/deps/` 归零
- [x] 8.3 `[YiBot]` **【红】** 编写保留面回归测试：`AUTH_ENABLED=false` 止血放行（按 query 身份 + 告警）、`TRUST_GATEWAY_IDENTITY=false` 走本地全量验签、`AUTH_LEGACY_QUERY_COMPAT=false` 彻底拒绝、网关头与令牌身份不一致被拒；运行确认失败原因正确
- [x] 8.4 `[YiBot]` 保留三开关与一致性防御语义使 8.3 转绿，并验证：`pytest tests/api/test_deps_auth_gateway.py` 全绿（DB 复核用例已改写）

## 9. YiBot：路由与账本删除

- [x] 9.1 `[YiBot]` **【红】** 编写路由面测试：`/user/login`、`/user/token/refresh`、`/user/logout` **不存在**；`/user/quota` 仍存在且响应 `data{date,used,quota,remaining}` 与入参不变；运行确认失败原因正确
- [x] 9.2 `[YiBot]` 删除三端点并把 quota 拆出到 `api/routes/quota.py`（前缀仍 `/user`）使 9.1 转绿，并验证：`pytest tests/api/` 中配额用例全绿
- [x] 9.3 `[YiBot]` **【红】** 编写旧伪登录接口下线测试：`/user/add`、`/user/detail/mobile`、`/user/delete/{mobile}` 不存在；运行确认失败原因正确
- [x] 9.4 `[YiBot]` 删除 `api/user.py`、`schemas/user_schema.py` 与 `schemas/auth_schema.py` 的 `LoginIn`/`RefreshIn`/`LogoutIn` 使 9.3 转绿，并验证：`grep -rn "user_schema\|LoginIn\|RefreshIn\|LogoutIn" --include="*.py" .` 归零
- [x] 9.5 `[YiBot]` **【红】** 编写账本下线测试：`data/mysql/models/user.py`、`data/mysql/user_repository.py` 删除后应用可正常启动（`Base.metadata` 不含 `user` 表），`main.py` 装配无 `UserRouter`；运行确认失败原因正确
- [x] 9.6 `[YiBot]` 删除 `User` 模型与 `user_repository` 并调整 `main.py` 路由装配使 9.5 转绿，并验证：应用 lifespan 启动成功、`pytest tests/api` 全绿
- [x] 9.7 `[YiBot]` **【红】** 编写 alembic 基线测试：版本链从新 0001 起算且不再引用 `user` 表，`alembic/env.py` 不再导入 `User` 模型；运行确认失败原因正确
- [x] 9.8 `[YiBot]` 重置 alembic 基线（新 0001 仅管 `session`/`session_message`）并清理 `alembic/env.py` 的 User 导入使 9.7 转绿，并验证：`alembic upgrade head` 在空 chatte 库上成功
- [x] 9.9 `[YiBot]` 删除绑定旧 `user` 表的脚本（`migrate_kb_admin.py`、`set_kb_admin.py`、`migrate_dedup_mobile.py`、`migrate_hash_pwd_report.py`）并验证：`grep -rn "models.user\|models import user" scripts/` 归零
- [x] 9.10 `[YiBot]` **【红】** 编写测试夹具清理测试：测试套件不再依赖 `user` 表建表（无 `User.__table__` 引用）；运行确认失败原因正确
- [x] 9.11 `[YiBot]` 清理 7 个测试文件的 `User` 建表夹具与随账本下线的用例（`test_auth_routes.py`、`test_password_migration.py`、`test_migrate_dedup.py` 等）使 9.10 转绿，并验证：`pytest tests/ -q` 全绿
- [x] 9.12 `[YiBot]` **【红】** 编写删除完整性测试：`chatte.user` 表已 DROP（迁移后），`session`/`session_message` 数据完好、`session.user_id` 引用不变；运行确认失败原因正确
- [x] 9.13 `[YiBot]` 执行 `DROP TABLE chatte.user` 与数据迁移（id 平移保 uid 连续性）使 9.12 转绿，并验证：存量 session / Checkpointer / `quota:llm:{uid}:{date}` 键不受影响

## 10. YiBot：测试取令牌通道与回归基线

- [x] 10.1 `[YiBot]` **【红】** 编写测试取令牌测试：需要用户令牌的 e2e / 脚本可经**仅 test profile 开启**的测试专用 grant 构造合法令牌，生产 profile 下该通道禁用；运行确认失败原因正确
- [x] 10.2 `[YiBot]` 实现测试专用 grant（profile 隔离 + 生产硬禁用）使 10.1 转绿，并验证：生产 profile 下调用被拒
- [x] 10.3 `[YiBot]` 全量回归：`.venv/bin/python -m pytest tests/ -q` 全绿 + `scripts/check_layering.py` 零违规 + `grep` 删除清单归零，并验证：三者全部通过且 README 测试基线数量按新口径更新

## 11. DubheHub 网关改造（跨仓）

- [x] 11.1 `[DubheHub]` **【红】** 编写用户路由 RS256 验签测试：网关以 JWKS / 静态公钥校验 RS256 用户令牌并消费 `sub/exp/scopes`；agent-token 路由仍以 HS256 + 密钥 K 校验；运行确认失败原因正确
- [x] 11.2 `[DubheHub]` 实现网关用户路由验签切换（HS256 → RS256）使 11.1 转绿，并验证：两套算法不混用（用户令牌与服务令牌各自校验）
- [x] 11.3 `[DubheHub]` **【红】** 编写路由切换测试：`/oauth/**`、`/.well-known/**`、`/portal/**` 直通限流 → user-center；`/admin/**` auth + admin scope；`/user/login`、`/user/token/refresh`、`/user/logout` 路由已移除；`/user/quota` upstream 不变；运行确认失败原因正确
- [x] 11.4 `[DubheHub]` 实现网关路由切换（新增 user-center upstream + 删除旧登录路由）使 11.3 转绿，并验证：Nacos discovery `dubhe-user-center` 多实例分流与摘除正常

## 12. Chatte 前端登录链路改造（跨仓）

- [x] 12.1 `[Chatte]` **【红】** 编写登录跳转测试：登录触发生成 `code_verifier` / `code_challenge(S256)` / `state` 并跳转 `/oauth/authorize`，不再直发 `/user/login`；运行确认失败原因正确
- [x] 12.2 `[Chatte]` 实现授权跳转使 12.1 转绿，并验证：密码不经业务服务提交
- [x] 12.3 `[Chatte]` **【红】** 编写回调页测试：`/callback` 校验 state（不匹配则拒绝、不兑换）、匹配则 `POST /oauth/token` 兑换并解码 id_token 取用户信息；运行确认失败原因正确
- [x] 12.4 `[Chatte]` 实现回调页与 id_token 解码使 12.3 转绿，并验证：state 不匹配路径不发兑换请求
- [x] 12.5 `[Chatte]` **【红】** 编写续期测试：`authFetch` 401 单飞续期骨架**保留**，端点改 `POST /oauth/token`（`grant_type=refresh_token`），响应按标准 OAuth2 格式解析；协议错误（`{error}`）与业务错误（`{code}`）按 URL 前缀分流；运行确认失败原因正确
- [x] 12.6 `[Chatte]` 改造续期端点与错误分流使 12.5 转绿，并验证：并发过期仍只触发一次续期、原请求被重放一次
- [x] 12.7 `[Chatte]` **【红】** 编写业务零改动回归测试：对话 SSE、配额、KB 管理页请求形态（`Authorization: Bearer` + `{code,msg,data,trace_id}` 解析）不变；运行确认失败原因正确
- [x] 12.8 `[Chatte]` 实现登出（`/oauth/revoke` + 可选 `/oauth/logout`）并回归业务零改动使 12.7 转绿，并验证：登出后本地登录态清理且全局会话失效

## 13. Station 门户（跨仓，新建前端仓）

- [x] 13.1 `[Station]` 新建 React 19 + Vite + TypeScript 工程（:5174，`VITE_API_BASE_URL` 指向网关 :19080）并验证：`npm run build` 通过且可访问
- [x] 13.2 `[Station]` **【红】** 编写 SSO 登录门户测试：未登录访问受保护页被引导至门户、提交凭据经网关 `/portal/**` 建立 AS 会话、登录即注册；运行确认失败原因正确
- [x] 13.3 `[Station]` 实现登录门户使 13.2 转绿，并验证：AS 会话 Cookie 落网关统一域（HttpOnly + SameSite=Lax）
- [x] 13.4 `[Station]` **【红】** 编写管理台测试：用户 / 角色 / scope / 客户端 / 审计页面可用，高危 scope 变更需二次确认（输入模板原文），`must_change_pwd` 时强制跳改密页；运行确认失败原因正确
- [x] 13.5 `[Station]` 实现管理台页面使 13.4 转绿，并验证：管理台自身也是 OIDC RP（授权码 + PKCE）

## 14. 端到端切换与验收

- [x] 14.1 按 design §上线步骤 执行切换序（user-center → Station → 网关加路由 → 数据迁移 → Chatte 切换 → YiBot 删除 → 网关删旧路由切 RS256），并验证：每步之间无窗口期出现「登录不可用 + 业务不可用」同时发生
- [x] 14.2 验收 A1（业务零改动）/ A3（claims 契约）/ A5（吊销即时性 → 旧 access 被拒 40104）/ A7（SSO 免密 + 全局登出）：并验证：对应 e2e 用例全绿
- [x] 14.3 验收 A6（refresh 并发仅一次成功）/ A9（登录即注册 + 统一 `40105` 口径）/ A10（首登强制改密服务端拦截）：并验证：对应用例全绿
- [x] 14.4 验收 A11（chatte 库无 `user` 表、user 库七表 + 种子、账号库级隔离、uid 连续性）：并验证：迁移验收脚本通过
- [x] 14.5 回归三仓既有测试套件全绿（YiBot pytest / DubheHub mvnw + lua tests）与 README 测试基线按新口径更新，并验证：三套件全绿且基线数字与实际用例数一致

## 15. Station 启动收尾（跨仓，2026-12-08 联调发现并修复）

- [x] 15.1 `[DubheHub]` **【红】** 补生产路由契约测试：CORS 默认白名单须同时放行 Station(:5174) 与 Chatte(:5173)；运行确认失败原因正确（131 passed / 1 failed）
- [x] 15.2 `[DubheHub]` 扩展 `deploy/register_prod_routes.sh` 的 `CORS_ALLOW_ORIGINS` 默认值（含 5174）并重新注册路由（R20–R30，`PHASE=switch`），使 15.1 转绿（132 passed）；并验证：`/admin/*` 预检对 `http://localhost:5174` 返回 `Access-Control-Allow-Origin`
- [x] 15.3 `[Station]` **【红】** 编写 OIDC RP 测试：PKCE 参数对（`code_challenge = base64url(SHA-256(code_verifier))`）、授权地址参数、`state` 不匹配拒绝且**不发起兑换**、令牌兑换/续期/登出的落地与清理；运行确认失败原因正确（3 个测试文件加载失败）
- [x] 15.4 `[Station]` 实现 RP 闭环使 15.3 转绿：`oidc.ts`（PKCE/state/授权地址/回调校验）、`tokenStore.ts`（access 驻会话存储 / refresh 持久化）、`auth.ts`（发起/兑换/续期/登出）、`/callback` 页、会话守卫接令牌、管理台登出入口；并验证：门户提交 → `/oauth/authorize` → 回跳 `/callback` → 换令牌 → 管理台可用
- [x] 15.5 `[Station]` 开发期同源代理（`/gw` 前缀剥离转发，见 design D27），避免 SPA 路由 `/admin` 与接口前缀撞名导致整页 404；并验证：`/admin` 返回 SPA、`/gw/admin/user/page` 透传网关
- [x] 15.6 `[Station]` 修正客户端列表契约（`/admin/client/page` 返回**列表**而非分页对象）与类型，使「客户端」页签不再崩溃；并验证：用户/角色/scope/客户端/审计五个页签均正常渲染，控制台无错误
- [x] 15.7 回归：Station `vitest` 31/31、`npm run build` 通过；DubheHub 数据面 `lua tests/run.lua` 132/132；user-center e2e 验收脚本 14/14（以 `station` 客户端身份，secret 取库中登记值）

## 16. 风险收口（跨仓，2026-12-08 修复启动联调暴露的遗留风险）

- [x] 16.1 `[user-center]` **【红】** 补测试库隔离用例：测试 schema 须与联调 schema 分离、连接串指向测试 schema、跨库连接串按 schema 名生成；运行确认失败原因正确（编译失败：API 不存在）
- [x] 16.2 `[user-center]` 改造 `MySqlTestSupport`：测试 schema 默认 `<联调库>_test`（可由 `TEST_MYSQL_SCHEMA` 覆盖）、管理账号自动建库并授权、跨库连接串不再硬编码库名；并验证：全量测试后联调库逐字节未变（快照比对）
- [x] 16.3 `[user-center]` **【红】** 补门户入口用例：`GET /portal/login` 须是真正的 302（不再是 200 + `redirect:` 字面量）、未登录输出登录表单（不打回授权端点形成重定向环）、跨站 `return` 被拒（防开放重定向）、配置门户 UI 后引导至前端登录页；运行确认失败原因正确（3 项失败）
- [x] 16.4 `[user-center]` 实现门户入口修复使 16.3 转绿：`LoginPortalEntryPoint` 支持外置门户 UI、`LoginPortalController` 输出真 302 / 内置登录表单、新增 `PortalTarget`（回跳地址同源校验）、新增 `user-center.portal-ui-url` 配置；并验证：`LoginPortalControllerTest` + `LoginPortalUiUrlTest` 全绿
- [x] 16.5 `[user-center]` **【红】** 补公共客户端用例：机密客户端**不得**注册 `NONE`（否则密钥可被绕过）、种子把 SPA 客户端登记为公共客户端（`client_secret` 为空）；运行确认失败原因正确（2 项失败）
- [x] 16.6 `[user-center]` 实现公共客户端改造使 16.5 转绿：客户端仓储按密钥有无分别注册认证方式、种子不再下发密钥；并验证：`SysClientRegisteredClientRepositoryTest` + `SeedServiceTest` 全绿
- [x] 16.7 `[user-center]` **【红】** 补公共客户端续期用例：授权码兑换与**续期**都只凭 `client_id`（不投递 `client_secret`）；运行确认失败原因正确（兑换通过、续期 400 `invalid_client`）
- [x] 16.8 `[user-center]` 实现公共客户端续期（design D29）：新增自定义客户端认证转换器 + provider，只接管续期（凭 `refresh_token` 认证），授权码流仍走内置 PKCE 校验；并验证：`PublicClientFlowTest` 2/2 绿
- [x] 16.9 `[Station]` / `[Chatte]` 前端去掉客户端密钥：令牌端点不再投递 `client_secret`、配置项与 `.env` 同步删除；并验证：单测断言请求体不含 `client_secret`，Station 32/32、Chatte 14/14
- [x] 16.10 `[user-center]` e2e 脚本改公共客户端流（`CLIENT_SECRET` 可选）；并验证：以 `station` 公共客户端跑通 14/14（含网关 RS256 验签与管理面）
- [x] 16.11 浏览器实测：Station 管理台以公共客户端登录成功（授权码 → 回调 → 换令牌 → 管理台），控制台无错误

## 17. 固定签名密钥库（跨仓，2026-12-08）

- [x] 17.1 `[user-center]` **【红】** 补密钥库用例：同一密钥库两次加载 kid 相同、不同密钥 kid 不同、其余别名作为历史公钥一并发布、未配置密钥库仍随机生成；运行确认失败原因正确（编译失败：构造器不存在）
- [x] 17.2 `[user-center]` 实现 `SigningKeyManager` 密钥库加载（PKCS12 / JKS）、kid 由 RFC 7638 指纹派生、多别名发布、密钥库模式禁止运行时轮换（明确报错并给出轮换流程）；并验证：`SigningKeyManagerKeystoreTest` 4/4 绿
- [x] 17.3 `[user-center]` 装配配置：`user-center.keystore.{path,password,alias,key-password}`；移除**从未生效**的 Spring Boot `jwks.key-pair` 配置并加注说明；并验证：实机两次重启 JWKS `kid` 一致（`vMKOlTHMHvSEg7HS7UJPnCnGwDcr0gUlshQ07fXFJ1c`）
- [x] 17.4 `[user-center]` README 补固定密钥库小节（生成命令、启动注入、轮换流程）；并验证：e2e 14/14（网关 JWKS 缓存清空后验签通过）
- [x] 17.5 `[user-center]` 测试环境关闭 Nacos 发现（surefire 设 `spring.cloud.nacos.discovery.enabled=false`）：发现客户端初始化会做主机名反查（DNS），无 DNS 环境阻塞数分钟；并验证：全量 154/154 绿、测试耗时显著下降

## 18. 平台管理员登录闭环（跨仓，2026-12-08）

- [x] 18.1 `[user-center]` **【红】** 补账号口径用例：非手机号未登记账号须被拒（`40106`）且不建户；已登记系统账号（`admin`）可用非手机号账号名登录；运行确认失败原因正确（1 项失败）
- [x] 18.2 `[user-center]` 实现：登录即注册收敛到手机号；新增 `InvalidAccountException`（40106，与凭据错误 40105 区分）；并验证：`UserAccountServiceTest` 12/12 绿
- [x] 18.3 `[user-center]` **【红】** 补令牌声明用例：访问令牌须携带 `must_change_pwd`；运行确认失败原因正确（1 项失败）
- [x] 18.4 `[user-center]` 实现：`UserProfile` 带出改密标记 → 令牌定制器注入 `must_change_pwd`；并验证：`TokenCustomizerTest` 8/8 绿
- [x] 18.5 `[Station]` 登录校验放宽为「账号非空」（`isValidMobile` → `isValidAccount`），文案改为「手机号 / 账号」；并验证：门户单测绿
- [x] 18.6 `[Station]` **【红】** 补令牌解析用例：`must_change_pwd=1` → 须改密；0/无标记/非法令牌 → 正常；运行确认失败原因正确（模块不存在）
- [x] 18.7 `[Station]` 实现 `auth/token.ts` 解析令牌载荷并接入 `probeSession`（首登强制改密主动分流）；并验证：Station 44/44 绿
- [x] 18.8 浏览器实测：平台管理员 `admin/admin` 登录成功并被引导至「修改初始口令」页；普通账号登录后直接进管理台

## 19. 界面展示当前登录人（跨仓，2026-12-09）

- [x] 19.1 `[user-center]` **【红】** 补令牌声明用例：访问令牌须携带 `name`（前端展示当前登录人）；运行确认失败原因正确（1 项失败）
- [x] 19.2 `[user-center]` 实现：令牌定制器注入 `name` 声明；并验证：`TokenCustomizerTest` 9/9 绿
- [x] 19.3 `[Station]` **【红】** 补身份解析用例：读出姓名 / 账号 / 角色；缺姓名降级为账号；无令牌或非法令牌 → 无登录人；运行确认失败原因正确（3 项失败）
- [x] 19.4 `[Station]` 实现 `parseIdentity` 并在管理台顶栏展示登录人（头像 + 姓名 + 账号 + 角色徽标）；并验证：Station 47/47 绿
- [x] 19.5 浏览器实测：登录后顶栏显示「用 用户8888 13800008888 admin」，控制台无错误
- [x] 19.6 运维：本地开发库（:13306）数据目录迁出 `/tmp`（macOS 会清理 3 天未访问的 /tmp ——开发库曾被静默删除），落到 `~/.local/uc-mysql`；新增 `deploy/dev-mysql.sh`（init / start / accounts / status）并写入 deploy/README

## Workflow follow-up

- 评审通过后归档本变更（`openspec archive decouple-user-center`）。
- 在途变更 `prod-arch-refactor`（`access-auth`）与 `unify-gateway`（`gateway-identity`）归档时，按本变更 spec 的变更后契约对齐签发侧语义——本变更未对其叠加 MODIFIED delta，归档后需复核两者不再描述「YiBot 签发令牌」的旧语义。
- 归档后需同步 `design/用户中心剥离技改.md` 的实施记录与 README 章节；本仓的可观测装配交付记录同步至 `design/全链路埋点指标监控技改.md`。
