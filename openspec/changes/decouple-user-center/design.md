# Design

> 方案依据：[`design/用户中心剥离技改.md`](../../../design/用户中心剥离技改.md) V1.1（方案 C：全量 OAuth2/OIDC 协议化 + SSO 跳转，终态一次性落地，不分阶段演进）。
> 同仓关联：[`design/全链路埋点指标监控技改.md`](../../../design/全链路埋点指标监控技改.md)——其 §6.3 要求本仓 **新建即带**可观测装配（本变更 D11）。
> 本文件只讲**怎么落地**；动因见 proposal.md，行为契约见 specs/。

## Context

- **本仓（user-center）现状**：全新空仓（仅 README + openspec 骨架，无源码）——本仓是**建设方**，交付主体即本仓的用户中心服务（协议端点 / 账本 / RBAC / 管理面 / 审计）；
- **剥离方（YiBot 仓）现状**：身份域全部内嵌——`core/security.py`（HS256 双令牌签发 / GETDEL 轮换 / bcrypt）、`api/routes/auth.py`（`/user/login` 登录即注册、`/user/token/refresh`、`/user/logout`）、`data/mysql/models/user.py` + `user_repository.py`（`chatte.user` 表）、`api/deps/auth.py`（网关身份头采纳 + 本地验签 + jti 黑名单 + DB 禁用复核）；
- **被剥离面已核实**：`core/security.py` 的签发 / 轮换 / 密码哈希、`api/routes/auth.py` 三端点、`data/mysql/models/user.py`、`data/mysql/user_repository.py`、`schemas/auth_schema.py` 的 `LoginIn`/`RefreshIn`/`LogoutIn`、`api/user.py`（伪登录旧接口 `/user/add`、`/user/detail/mobile`、`/user/delete/{mobile}`）、`scripts/migrate_kb_admin.py`、`scripts/set_kb_admin.py`、`scripts/migrate_dedup_mobile.py`、`scripts/migrate_hash_pwd_report.py`（后两个绑定旧 `user` 表）、`alembic/versions/0001*`+`0002*`（均针对 `user` 表）、`.env` 的 `JWT_SECRET`/`JWT_REFRESH_SECRET`；
- **删除连带面（文档未列、代码核实）**：`api/deps/auth.py` 的 DB 禁用复核、`api/user.py` + `schemas/user_schema.py`、`alembic/env.py` 的 `User` 模型导入、7 个测试文件的 `User` 表建表夹具、`tests/api/test_deps_auth_gateway.py` 的 DB 复核用例——**删表不删这些则 ImportError / 建表失败**，必须同批处理；
- **保留面（不得误删）**：`/user/quota`（拆出到 `api/routes/quota.py`，前缀仍 `/user`）、`core/quota.py` + `quota:llm:*` 计量、`AUTH_ENABLED` / `TRUST_GATEWAY_IDENTITY` / `AUTH_LEGACY_QUERY_COMPAT` 三开关、网关头与令牌一致性防御、`X-User-Id` 采纳、legacy query 兼容回退与告警；
- **跨仓现状**：DubheHub 网关（APISIX 数据面 + Java 控制面）用户路由验签为 HS256 + 密钥 K；Chatte 前端已有 `authFetch`（注入头 / 401 单飞续期 / 重放）+ `tokenStore`（access 内存 + refresh localStorage）骨架——**登录链路换端点后该骨架整体保留**；
- **基础设施**：MySQL（chatte 库 + 将增 user 库，账号分置）、Redis（共享实例）、Nacos（服务发现）。

## Goals / Non-Goals

**Goals:**

- 身份权威单一化：签发、账本、RBAC、审计全部归用户中心，**协议端点不做自研**（Spring Authorization Server 装配）；
- 验签密钥面收敛：用户令牌签发私钥仅存用户中心，网关与 YiBot 仅持公钥；
- **业务面零改动**：`/chat/*`、`/user/quota`、`/rag/*` 的请求形态、claims 消费契约、统一响应包装与业务码段一字不动；
- 数据迁移可回退：uid 数值平移保连续性，存量 session / Checkpointer / Redis 配额键不失效；
- 存量会话与审计双轨并行期明确：**不设观察期**（未上线无数据）。

**Non-Goals:**

- 不做社交登录（微信 / Google IdP 联合）、不做 MFA / 生物识别（Station 后续演进）；
- **服务间身份不协议化**：agent-token 仍由 DubheHub 控制面 HS256 签发，密钥 K 仅剩此一处用途，mcp-servers / 脚本调用链路零改动；
- HolaRAG 的 KB 业务域可见范围（数据授权映射）仍留 HolaRAG——功能授权（scope）与数据可见范围两道闸门不合并；
- 不改 LLM Token 配额语义：`/user/quota`、`core/quota.py`、`quota:llm:*` 全部留 YiBot（计量数据源在 LLM 回调，含网关不可见的进程内调用，拦截点须在进图之前）；
- 不改 RAG 引擎侧 scope ∩ 可见范围判定逻辑；
- 不做用户中心的社交账号 / 找回密码 / 邮箱验证（不在本次技改范围）。

## Decisions

### D1：协议实现用 Spring Authorization Server，不自研 OAuth2

**决策**：用户中心用 SpringBoot 3 + Spring Authorization Server 装配标准端点，仅定制三处（密码登录 / 登录即注册过滤器、令牌定制器注入 `uid/mobile/role` 与 RBAC scopes、客户端注册走 `sys_client` 表）。

**备选**：
- A. **自研 OAuth2/OIDC**：需自行实现授权码、PKCE、令牌端点、发现文档、JWKS 轮换、RP-initiated logout——协议细节（尤其是 state / PKCE / redirect_uri 精确匹配）极易出安全漏洞，且与「AS 登录入口唯一」的终态目标相比并无收益。**不采纳**。
- B. **沿用现有私有 REST 契约**（现状）：与「全量 SSO、一次登录全线通行」直接冲突，多入口各维护登录态。**不采纳**。
- C. **Keycloak 等第三方 IdP**：引入额外中间件与运维面，RBAC 模型无法贴合本方案的 scope 模板 + `{uid}` 插值语义。**不采纳**。

**理由**：现有双令牌语义（短时 access + GETDEL 原子轮换 + jti 黑名单）与 OAuth2 标准几乎一一对应，协议化是「方言翻译成标准语」，增量成本集中在授权码跳转与端点装配，AS 提供零自研实现。

### D2：claims 消费契约零变化——令牌定制器在标准 claims 上原样注入

**决策**：access 令牌在标准 claims 之上原样注入既有集合：`sub`（=uid 字符串）、`uid`、`mobile`、`role`、`scopes`（数组）、`type=access`、`jti`、`iat`、`exp`（30min）。网关读 `sub/exp/scopes`、YiBot 复核读 `type/jti/uid/mobile/role`——**两方消费的 claims 一字不改**，只是签名算法与密钥形态从 HS256/K 换成 RS256/JWKS。

**备选**：A. 改用标准 `scope` 字符串字段并让消费方自行解析 → 消费方（网关 Lua 插件、YiBot Python）解析逻辑要改，且数组 / 字符串两种表示并存易错。**不采纳**。B. 让消费方改读 `userinfo` 端点 → 每请求一次网络往返，破坏本地离线验签。**不采纳**。

**理由**：这是「业务接口零改动」得以成立的技术前提——消费契约不变，变的只是验签方式。

### D3：scopes 由用户 RBAC 决定，不由 client 请求决定

**决策**：授权请求里的 scope 仅作 `openid` 声明用；实际签发的 scopes 一律由用户角色绑定的 scope 模板插值而来（`{uid}` 唯一允许占位符，其余 `{...}` 保存时拒绝）。签发路径与续期路径走同一套 RBAC 计算。

**备选**：A. scope = client 请求 ∩ 用户授权 → client 仍可通过申请扩大自身权限面，授权边界退化为客户端自觉。**不采纳**。B. 沿用 `build_user_scopes()` 硬编码 → 与「RBAC + scope 模板可视化配置」目标直接冲突。**不采纳**。

**理由**：防止客户端伪造扩大授权；模板占位符白名单防模板注入。

### D4：YiBot 复核层保留「验签 + 黑名单」，删除 DB 禁用复核

**决策**：`api/deps/auth.py:get_current_user` 保留双源身份复核骨架（网关身份头采纳 → 本地公钥验签 → jti 黑名单 → 头/令牌一致性防御），**删除**「复核二：DB 禁用查询」。封号即时性改由吊销链路承接：AS 遍历用户活跃令牌索引，把全部 jti 写入 `auth:deny:{jti}` 并删除其 refresh 白名单，同步销毁该用户 AS 会话。

**备选**：A. 保留 DB 复核（远程调用户中心查 disabled）→ 每请求一次跨服务调用，且 YiBot 重新依赖用户库（与「剥离后不持用户表」矛盾）。**不采纳**。B. 完全交给网关查黑名单 → 网关是**无状态验签**设计（`unify-gateway` 已定决策），加状态查询会把吊销语义与网关解耦设计绑死。**不采纳**。

**理由**：YiBot 每请求已有的黑名单查询逻辑与键名 `auth:deny:{jti}` **零改动**，即时性与原 DB 复核等价；YiBot 复核层从此不依赖任何用户表。

### D5：Redis 键空间拆分，deny 键名不变

| 键 | 语义 | 写方 | 读/删方 | 归属 |
|---|---|---|---|---|
| `auth:refresh:{jti}` | refresh 白名单，TTL=7d | AS 签发 | AS（GETDEL 原子轮换） | **迁用户中心** |
| `auth:deny:{jti}` | access 黑名单，TTL=剩余有效期 | AS（revoke/封号/强制下线） | **YiBot 复核层** | 键名不变，读侧零改动 |
| `auth:user_tokens:{uid}` | 用户活跃令牌索引（SET） | AS 签发 SADD | AS 强制下线遍历 | **新增**（用户中心） |
| `quota:llm:{uid}:{date}` | 当日 Token 用量 | YiBot | YiBot | **留 YiBot** |
| `spring:session:*` | AS 登录会话 | AS 门户 | AS 授权端点 | **新增**（用户中心） |

**理由**：`deny_key()` 实现零改动即维持了吊销复核的即时性；refresh 白名单迁走是因为轮换权归签发方（只有 AS 签发 refresh，YiBot 不再签发也不需要知道白名单）。

### D6：数据迁移保 uid 连续性，alembic 基线重置

**决策**：`user.sys_user.id` 保留原 `chatte.user.id` 数值。迁移幂等：`INSERT ... ON CONFLICT(mobile) UPDATE`，`kb_admin=1 → 绑 kb_admin 角色，否则绑 user 角色`；随后 `DROP TABLE chatte.user`。chatte 库 alembic 版本链**重置**——`0001*`/`0002*` 均针对 `user` 表，新链从 0001 起算仅管 `session`/`session_message`（Checkpointer 三表由 `AIOMySQLSaver` 自管，不纳入版本管理）。

**理由**：uid 是 session 检查点标识（`user-{uid}-{sid}`）、Redis 配额键（`quota:llm:{uid}:{date}`）与既有 `sys_user.id` 的关联键——**数值平移保连续性**意味着存量会话不失效、无需数据订正。

**备选**：A. 重建自增 ID（`sys_user.id` 从 1 重新分配）→ 所有存量 uid 变化，Checkpointer 与配额键全部失效，需全量数据订正。**不采纳**。

### D7：bcrypt 哈希跨语言平移，$2b$ 前缀 Java 侧兼容

**决策**：Python `bcrypt` 生成的 `$2b$` 哈希平移到 `user.sys_user.hash_pwd`；Java 侧 `BCryptPasswordEncoder` 兼容 `$2a`/`$2b`——**以一条真实迁移哈希的跨语言校验作为 TDD 显式验收项**。

**理由**：这是两语言栈间唯一的数据格式耦合点，必须显式验证而非假设。

### D8：AS 会话 Cookie 落网关统一域（门户提交经网关）

**决策**：登录门户提交走网关 `:19080`（与协议端点同域），会话 Cookie 落该域（`HttpOnly` + `Secure` + `SameSite=Lax`）；SPA 只消费回跳的授权码，不直接读写 AS Cookie。

**备选**：门户提交直接打 user-center 跨域 → 会话 Cookie 无法在授权端点读取，SSO 静默授权失效。**不采纳**。

**理由**：R5 风险的正解——保证「AS 授权端点能读到自己的会话」这一 SSO 前提。

### D9：测试取令牌通道（直连删除后的取令难题）

**决策**：需要用户令牌的 e2e / 脚本改从 AS 走授权码流（测试 client + 浏览器上下文），或走**仅 `test` profile 开启、生产禁用的测试专用 grant**。服务间流量本就走 agent-token，不受影响。

**理由**：R7 风险的正解——签发域用例迁 Java 侧承接后，Python 侧仍需能构造「合法用户令牌」来验证复核层；测试专用 grant 是最小可行方案且生产关闭。

### D10：本变更的 spec 与 task 落在 user-center 仓（建设方）

**决策**：本变更（`decouple-user-center`）的 spec 与 task **全部落在本仓（user-center）的 `openspec/`**——因为本仓是**建设方**：交付主体就是本仓的用户中心服务代码（协议端点 / 账本 / RBAC / 管理面 / 审计）；YiBot 是**剥离方**（删除签发与账本域、复核层瘦身），其改动在 YiBot 仓执行；DubheHub / Chatte / Station 的改动在各自仓执行。本变更的 tasks 中以「跨仓任务」标注归属与交付物。

**理由**：交付主体是本仓代码，变更状态与代码同仓演进；而剥离方虽改动面更大，却是**被动的下游改造**——其契约变更完全由本仓的签发契约决定（claims 集合、吊销语义、Redis 键名皆由本仓定义）。按「交付主体所在仓建变更」的原则落在本仓；与 YiBot 仓 `unify-gateway` 等跨仓变更的同源做法一致（跨仓变更在主体仓建目录，task 表逐仓标注归属）。

**备选**：
- A. 仍落在 YiBot 仓（剥离方改动多，看着像主体）——实为倒置：交付物主体是本仓服务，且剥离方契约由本仓决定；**不采纳**。
- B. 每仓各建一份变更——同一份跨仓契约被拆成 N 份 delta 易漂移，且 A5 / A7 类跨仓验收无处落笔；**不采纳**。

### D11：user-center 新建即带可观测装配

**决策**：本仓工程骨架**从第一行起**即装配 Micrometer + actuator `/metrics`、SkyWalking java-agent 与事件 JSON 日志（`{event, trace_id}`，对齐 YiBot schema），登录 / 令牌 / 管理操作事件按同仓监控方案的约定索引前缀入 ES。

**理由**：同仓 `design/全链路埋点指标监控技改.md` §6.3 已明确「user-center **新建即带**」——若先按无埋点建成再补，等于二次改造一个已上线的鉴权服务：鉴权链路补埋点需在关键路径插桩，回归面远大于新建时一并装配。**新建即带**是唯一无返工路径。

**备选**：A. 先建服务、后续变更再加埋点——返工且需重测全部端点；**不采纳**。

### D12：迁移账号与应用运行账号严格分离

**决策**：数据迁移需要跨库读取剥离方库 `chatte.user`，而**应用运行账号按设计只持有 `user.*` 库级权限**（最小权限红线）。两者不可混用——装配两个独立的 `JdbcTemplate`：

| 模板 | 账号 | 权限 | 用途 |
|---|---|---|---|
| `jdbcTemplate`（主 bean） | `dubhe_user_center` | 仅 `user.*` | 应用运行期全部读写 |
| `migrationJdbcTemplate` | 迁移账号（运维一次性） | 可读 `chatte` | **仅**一次性迁移脚本 |

迁移账号凭据仅经环境变量注入（`USER_CENTER_MIGRATION_*`），**不进应用运行配置**，迁移完成后即吊销。

**理由**：若让应用账号持有 `chatte` 读权限，「剥离后不持用户表」的安全收益即被抵消——应用进程仍可读旧账本。迁移是运维动作而非应用能力，两者必须用不同凭据表达。

**实现注记**：`JdbcTemplateAutoConfiguration` 带 `@ConditionalOnMissingBean(JdbcOperations.class)`——一旦声明任一 `JdbcTemplate`，自动装配即退让，故两个模板都须**显式声明**（并对注入点加 `@Qualifier`），否则会出现「只剩迁移模板、默认库指向 chatte」的静默错配。

### D13：sys_client 增补 client_secret 列

**决策**：在技改方案 §5.1 的 `sys_client` DDL 之上**增补 `client_secret` 列**（迁移脚本 `V2__client_secret_column.sql`），语义：空串 = 公共客户端（SPA，强制 PKCE），非空 = 机密客户端（`CLIENT_SECRET_BASIC`）。

**理由**：§9 红线允许「仅允许关闭 PKCE 于机密型服务端 client」——但原 DDL 无密钥列。**无密钥的客户端一旦关闭 PKCE 即等于任何人可冒充**（AS 侧无法验其身份）。故机密客户端必须有密钥，否则该开关不可用。

**备选**：
- A. 不增列，机密客户端用配置外置密钥 → 密钥与客户端注册分离，管理台改客户端时密钥对不上号，且多客户端需多份配置；**不采纳**。
- B. 不增列，机密客户端也走公共模式（关闭 PKCE）→ 等价于无认证的客户端可换取令牌；**不采纳**（安全红线）。

**兼容**：V1 迁移保持技改方案 §5.1 原样，`V2` 增列——已有环境的 `sys_client` 无需重建。

### D14：授权记录落共享库（多实例兑换的前提）

**决策**：启用 `JdbcOAuth2AuthorizationService`（AS 官方 `oauth2_authorization` 表，迁移脚本 `V3__oauth2_authorization.sql`）。授权码 / 令牌 / 授权记录落**共享 MySQL**。

**理由**：design §4.6 要求「授权在实例 A 发起、令牌在实例 B 兑换」——AS 默认的 `InMemoryOAuth2AuthorizationService` 只存在于签发实例的内存里，负载均衡到另一实例兑换必然失败（授权码查无此人）。授权码单次有效与 TTL ≤ 5min 由 AS 的取出即删除语义保证。

**实现注记**：
- 会话主体用 **uid 字符串**——授权记录以 JSON 持久化，Spring Security 的 Jackson 白名单只允许基本类型；自定义主体对象会反序列化失败。角色与 scope 在签发时按 uid 查 RBAC 得出。
- JWKS 端点与签名共用一个 `JWKSource`：签名需要私钥，而 AS 的 `NimbusJwkSetEndpointFilter` 用 `jwkSet.toString()` 输出——**只含公钥材料**，私钥不外泄。
- **AS 过滤链须单独豁免 CSRF**（`/oauth/token`、`/oauth/revoke`）：这两端点是 SPA 的后端通道，非浏览器调用；否则每次令牌兑换/续期都 403。

### D15：门户提交豁免 CSRF，依赖同源 + SameSite=Lax

**决策**：`/portal/**` 豁免 CSRF 校验。

**理由**：design §9.3 明确「AS 登录门户提交走同源 + SameSite=Lax 会话 Cookie，CSRF 由 state + 同源策略双保险」——门户提交不经浏览器表单令牌，而靠同源策略与 state 防跨站。

### D16：注入 claim 的类型须落在 AS 安全白名单内

**决策**：令牌定制器注入的 claim 值只用**字符串与普通集合**：
- {@code uid} 以**字符串**承载（与 {@code sub} 同为 uid 字符串）；
- {@code scopes} 用 {@code ArrayList}（非 {@code List.copyOf} 的不可变实现类）。

**理由**：访问令牌的 claims 会随令牌元数据写入**共享授权库**（design D14），读取时由 AS 的 Jackson 安全模块按白名单还原。实测两类值会被拒：
- 数值型 claim（{@code java.lang.Long} 不在白名单）；
- 不可变集合实现（{@code java.util.ImmutableCollections$ListN} 不在白名单）。

**兼容**：claim **名称集合不变**，仅 {@code uid} 的 JSON 类型由数值改为字符串——消费方 YiBot 的 {@code normalize_uid} 本就同时接受字符串与数值（§8.2 既有实现），网关不读 {@code uid}，故消费契约不受影响。

### D17：客户端 scope 申请越权由协议层直接拒绝

**决策**：客户端申请未注册到自己名下的 scope 时，授权请求被协议层拒绝（{@code invalid_scope}），而不是静默忽略。

**理由**：AS 的客户端模型要求「请求的 scope ⊆ 客户端注册的 scope」。本方案的客户端注册表（{@code sys_client}）无 scope 列，故客户端只能申请 {@code openid}——**越权申请在协议层即被拒**，比「签发时忽略」更早、更强地阻断伪造扩大授权。

**签发口径**：无论客户端申请了什么，访问令牌的 {@code scopes} 与标准 {@code scope} 声明**一律取自用户 RBAC**（用户角色 → scope 模板 → 插值去重）——客户端申请不参与签发。

### D18：登出回跳白名单由前置守卫裁决（登出成立，跳转被拒）

**决策**：{@code /oauth/logout} 的回跳地址白名单（{@code sys_client.post_logout_uris}）由**前置守卫**裁决，而非交由 AS 原生校验：

- 白名单内 → 交回 AS 标准流程（销毁会话 + 302 回跳 + 原样回传 {@code state}）；
- 白名单外 → **先销毁会话（登出成立）**，再以 {@code invalid_request} 拒绝跳转（400，不带 {@code Location}）。

**理由**：AS 原生实现在回跳地址越界时抛 {@code invalid_request} 并返回 400——**会话并未销毁**，用户「既没登出、也没被回跳」，与本方案的规格（「系统完成登出但拒绝跳转至该地址」）直接冲突。守卫以 AS 的公开扩展点 {@code OidcLogoutEndpointConfigurer#logoutRequestConverter} 挂载，运行在 AS 默认转换器**之前**，不改动 AS 内部实现。

**归属校验**：销毁会话前校验「当前会话的用户」与「id_token 所属用户」一致——否则任何人都能拿伪造的 {@code id_token_hint} 踢掉他人会话。

**副作用收敛**：Spring Security 的 {@code logout} 过滤器与 OIDC 登出端点**不再共用 {@code /oauth/logout} 路径**——同一路径两套实现（前者不带回跳白名单校验）是开放重定向的潜在陷阱。

### D19：Spring Session 启用索引型仓储（按主体名反查会话）

**决策**：{@code spring.session.redis.repository-type=indexed}。

**理由**：Spring Boot 3.3 默认装配的是**无索引**的 {@code RedisSessionRepository}——没有主体名索引，无法按用户反查会话。索引型仓储（{@code RedisIndexedSessionRepository}）是三处能力的共同前提：

<ul>
  <li><b>强制下线销毁登录态</b>——按主体名（uid 字符串）反查并删除该用户的全部会话；</li>
  <li><b>AS 的 {@code sid} claim</b>——id_token 携带会话标识，登出时校验会话归属；</li>
  <li><b>SSO 会话一致性</b>——多实例下按主体查会话，不依赖实例本地内存。</li>
</ul>

**连带约束**：Redis 自此是**硬依赖**（刷新白名单 / deny 黑名单 / AS 会话三者皆在其上）——单元测试基座不得再排除 Redis 自动配置。

### D20：覆写 tokenGenerator 后必须自行挂上令牌定制器

**决策**：自建 {@code JwtGenerator} 时显式 {@code setJwtCustomizer(tokenCustomizer)}。

**理由**：AS 仅在**自建默认** token generator 时把 {@code OAuth2TokenCustomizer} 注入 {@code JwtGenerator}；一旦通过 {@code OAuth2AuthorizationServerConfigurer#tokenGenerator(...)} 覆写生成链，AS 便不再代挂定制器——{@code uid} / {@code mobile} / {@code role} / {@code scopes} / {@code type} 等自定义 claims 会**静默丢失**（令牌仍能签发、验签仍通过，故极难在联调前发现）。

**为何必须覆写生成链**：AS 1.3 不给公共客户端签发刷新令牌，而本方案的 SPA 客户端必须能续期，故须插入自定义 {@code UserRefreshTokenGenerator}（design §4.5）——覆写生成链不可回避，定制器必须随之显式挂载。

### D21：管理面自证——Bearer 令牌 + 方法级 scope 判定

**决策**：{@code /admin/**} 以 **Bearer 访问令牌**认证，权限由令牌的 scopes 判定（方法级 {@code @PreAuthorize("hasAuthority('SCOPE_admin:user:read')")}）。

**理由**：管理台自身也是 OIDC RP，自然持有用户的访问令牌。用户中心自证（令牌验签 + scopes 判定）而非信任网关注入的身份头——项目边界就不会因为网关配置错误而越权。

**响应口径**：管理面错误用「HTTP 状态表达类别 + 业务码表达原因」双轨：40001/40101/40301/40302/40901/50000；协议端点**不套**业务包装（标准格式即契约）。

### D22：审计与变更同事务，审计写失败则阻断管理操作

**决策**：管理写操作与其审计条目处于**同一事务**；审计写入失败 → 审计写入抛异常 → 事务回滚 → 管理操作**不产生任何效果**（返回 50000）。

**理由**：「变更已生效但审计没落库」是审计链路的最大漏洞。审计写入前先校验当前确有活跃事务（{@code TransactionSynchronizationManager.isActualTransactionActive()}）——脱离事务调用立即失败，避免中间态。

**高危标记**：{@code sys_audit_log} 需补 {@code high_risk} 列（V4 迁移）——scope 字典增删改、客户端注册与回调地址变更等直接影响授权边界的操作，审计条目须可按高危检索。

### D23：首登强制改密在服务端拦截（不依赖前端引导）

**决策**：管理写操作前服务翇查询 {@code sys_user.must_change_pwd}：为 1 则拒绝（业务码 40302）。管理读操作放行（前端需渲染「请先修改初始口令」）。

**理由**：前端引导只是体验，不是约束——令牌里的标记会过期，而查库随改密立刻生效。

**区分**：管理员**自身**改密（{@code POST /admin/password/change}）不清除当前令牌；管理员**重置他人**口令则联动强制下线（旧令牌不可用）。

### D24：高危变更需二次确认；内置角色不可删但可编辑绑定

**决策**：scope 字典增删改、客户端注册与回调地址变更统一要求请求体带 {@code confirm=true}；未确认则拒绝（业务码 40901）。{@code sys_role.builtin=1} 的内置角色（user / admin）**本身不可删除**，但其 scope 绑定可编辑。

**理由**：两类变更直接决定授权边界，必须留下「有意为不可能是误操作」的证据（二次确认 + 高危审计）。内置角色删除会特权化授权面，但其 scope 绑定可调整——两者分开开放。

### D25：网关自验签用户令牌（不复用 APISIX 内置 jwt-auth）

**决策**：用户路由的 RS256 验签由 **agent-gateway 插件自实现**（`gateway-plugins/src/rsa_verify.lua`），公钥来自用户中心 JWKS 端点；**不复用** APISIX 内置 `jwt-auth`。

**理由**（集成环境实跑暴露）：
- 该 APISIX 版本的 `jwt-auth` **不支持 JWKS 地址**（`key` 只吃静态密钥），拿不到用户中心的公钥；
- `jwt-auth` 仅在**命中具名 consumer** 时才把已验签载荷写入 `ctx.jwt_auth_payload`，匿名消费者路径**不写载荷**（插件拿不到 sub/scopes）；
- 自实现可完全掌控「算法白名单只认 RS256」「kid 轮换未命中即拒」「JWKS 只在 rewrite 阶段拉取、请求线程只读缓存」。

**边界**：验签只做**签名与过期**，授权判定仍在用户中心（scope 逐接口判定）——网关只把 sub/scopes 作为身份头注入，不做业务授权。

**代价与取舍**：JWK→PEM 的 DER 编码由本仓自实现（约 60 行），换来「无第三方 JWK 库、行为可控、可本地单测」；签名验签依赖镜像内的 `resty.openssl`（APISIX 自带），由端到端验收覆盖。

### D26：网关插件 adapter 缓存须随路由配置失效

**决策**：agent-gateway 插件的 adapter 缓存键 = `route_id` **+ 配置指纹**；指纹变化即重建 adapter。

**理由**：adapter 原先只按 `route_id` 缓存——改了路由配置（切验签方式 / 换 JWKS 地址 / 换共享密钥）后仍**静默沿用旧配置**，直到 worker 重启才生效。切换过程中表现为「路由配置已改、行为却没变」，且旧凭据继续被使用。

**验收**：切换序 `PHASE=add → PHASE=switch` 两阶段之间的行为差异，即由此缺陷暴露。

### D27：Station 开发期走同源代理（`/gw` 前缀），SPA 路由与接口前缀分离

**决策**：Station 开发期的接口基址为 `/gw`（`VITE_DEV_API_PREFIX`），由 Vite 代理剥离前缀后转发到网关；SPA 路由（`/login` `/callback` `/admin`）留在 `:5174` 本地。

**理由**：① **同源**——AS 会话 Cookie 落 `localhost:5174`（host-only），不受第三方 Cookie 策略影响，也不必依赖网关的 CORS 放行；② **不撞名**——SPA 路由 `/admin` 与接口前缀 `/admin` 同名时，代理会把整页跳转发给网关（404），控制台无法进入。

**验收**：门户提交 → `/gw/portal/login` 建立 AS 会话 → 跳 `/gw/oauth/authorize` → 回跳 `/callback` → 换令牌 → `/admin` 正常渲染。

### D28：网关 CORS 白名单须覆盖 Station 来源

**决策**：网关路由注册脚本 `deploy/register_prod_routes.sh` 的 `CORS_ALLOW_ORIGINS` 默认值同时放行 Chatte(`:5173`) 与 Station(`:5174`)；生产按实际域名覆盖。

**理由**：Station 直连网关（生产构建）时是跨域来源，白名单只含 5173 会导致浏览器拦截管理面请求（表现为「网关 200 但前端拿不到数据」）。

**验收**：生产路由契约测试断言默认白名单含两个门户来源；`OPTIONS /admin/user/page` 对 `http://localhost:5174` 返回 `Access-Control-Allow-Origin`。

### D29：SPA 客户端为**公共客户端**（密钥不得下发前端）

**决策**：`chatte` / `station` 登记为**公共客户端**（`sys_client.client_secret` 为空，
`require_pkce=1`）——前端只凭 `client_id` + PKCE 认证，**不持有任何密钥**。
机密客户端（有密钥）**不得**注册 `NONE` 认证方式——否则密钥可被完全绕过，形同虚设。

**理由**：密钥一旦进浏览器产物，任何人取到产物即可冒充客户端发起授权码兑换；
此前「明文经环境变量投递给前端」的机密客户端模式等于公开密钥。

**续期补齐**：AS 1.3.2 内置 `PublicClientAuthenticationProvider` 对公共客户端一律要求
`code_verifier`（那是授权码流的 PKCE 校验），内置转换器也只匹配「授权码 + code_verifier」
请求——**公共客户端无法续期**（`invalid_client`）。故新增自定义
客户端认证转换器 + provider，**只接管续期**（凭 `client_id` + `refresh_token` 认证，
刷新令牌本身就是续期凭据）；授权码流仍走内置 provider 的完整 PKCE 校验。

**验收**：公共客户端授权码兑换与续期均成功（`PublicClientFlowTest`）；
前端令牌请求体不含 `client_secret`（Station / Chatte 单测断言）。

### D30：测试库与联调库隔离

**决策**：集成测试一律落在**独立 schema**（外部 MySQL 模式默认 `<联调库>_test`，
可用 `TEST_MYSQL_SCHEMA` 覆盖；容器模式沿用一次性容器），由管理账号自动建库并授权。

**理由**：测试与联调共用 `user` 库时，Flyway 迁移 + 幂等种子会重写
`sys_client.client_secret`、冲掉验收账号的角色绑定——表现为「昨天还能用的联调环境，
今天令牌兑换报 `invalid_client`」，且故障点远离真正的改动。

**验收**：全量测试跑完后联调库内容逐字节不变（快照比对）；`TestSchemaIsolationTest` 断言
测试 schema 与联调 schema 分离。

### D31：签名密钥用**固定密钥库**（kid 重启不变）

**决策**：签发私钥从固定密钥库加载（`user-center.keystore.*` / `USER_CENTER_KEYSTORE*`），
**kid 由密钥材料派生**（RFC 7638 指纹）——重启不变、多实例一致；密钥库内其余别名作为
历史公钥一并发布（轮换跨重启不丢）。未配置密钥库时按开发期行为随机生成。

**理由**：此前每次启动随机生成密钥 → `kid` 必变 → ① 网关 JWKS 缓存（300s）在用户中心
重启后立刻失效，旧令牌全部验签失败（表现为「重启一次，业务面全线 401」）；
② 多实例部署时各实例 `kid` 不同，同一客户端令牌在不同实例上行为不一致。

**注**：`application.yml` 中 Spring Boot 的 `jwks.key-pair` 配置**从未生效**（本仓自定义
`JWKSource` 优先）——已移除并改为指向 `user-center.keystore`，避免「配置了却无效」的假象。

**轮换**：密钥库模式不支持运行时换钥（`rotate()` 明确拒绝——运行时换出的随机密钥重启即丢）。
轮换＝密钥库新增别名 + 改 `USER_CENTER_KEY_ALIAS` + 重启（旧别名自动作为历史公钥发布）。

**验收**：`SigningKeyManagerKeystoreTest` 断言同一密钥库两次加载 kid 相同、不同密钥 kid 不同、
其余别名作为历史公钥发布；实机两次重启 JWKS `kid` 一致。

### D32：登录账号口径（手机号自助建户 / 系统账号须已登记）+ 改密标记随令牌下发

**决策**：
1. **登录即注册仅对手机号开放**——未登记的 11 位手机号自动建户；**非手机号账号**
   （如平台管理员 `admin`）**已登记**才可登录，未登记返回 `40106 账号格式非法`
   （不建垃圾账号）。门户前端只校验「非空」，格式由服务端裁定。
2. 访问令牌新增 `must_change_pwd` 声明（0/1）——前端据此**主动**跳改密页；
   服务端仍在 `/admin/**` 写操作上兜底拦截（`40302`），前端引导只是体验。

**理由**：① 原前端硬校验「11 位手机号」，把系统内置账号 `admin` 挡在门外（平台管理员无法登录）；
② 改密标记此前只存在于服务端（写操作被拒时才知道），前端永远触发不了改密页——
规范要求的「改密完成前拒绝使用管理功能」在体验上缺环。

**验收**：`UserAccountServiceTest` 断言非手机号未登记账号被拒（40106，不建户）、已登记系统账号可登录；
`TokenCustomizerTest` 断言令牌带 `must_change_pwd`；Station 单测断言令牌解析与分流。

### D33：令牌携带姓名声明，前端展示「当前登录人」

**决策**：访问令牌注入 `name` 声明（与管理面列表同一口径的姓名），前端自令牌声明读出
姓名 / 账号 / 角色，在管理台顶栏以「头像 + 姓名 + 账号 + 角色徽标」展示。

**理由**：管理台是**多管理员共用**的操作台——界面不显示当前登录人时，无法判断
「这一串操作是谁做的」，审计追责与日常运维都需要它。

**边界**：前端解析令牌**只用于界面展示**，不作为信任依据——真正的信任锚点是
access token 的服务端校验（网关 RS256 验签 + 用户中心 RBAC）。

**验收**：`TokenCustomizerTest` 断言令牌带 `name`；Station 单测断言身份解析与缺字段降级。

## 架构设计

```
Chatte 前端 :5173                     Station 门户 :5174（React，独立仓库）
  │ ①生成 code_verifier/state           │ SSO 登录门户 /login（AS 登录页宿主）
  │ ②302 /oauth/authorize（PKCE S256）   │ 管理台 /admin/*（自身也是 OIDC RP）
  ▼                                      ▼
┌────────── DubheHub APISIX 网关 :19080（唯一入口）────────────┐
│ /oauth/* /.well-known/* /portal/*  直通限流 → user-center   │
│ /chat/* /user/quota /rag/* /agent/v1/*  auth 模式（RS256 验签 → 限流 → 注入 X-User-Id）│
│ /admin/**  auth + admin scope → user-center                │
└───────┬────────────────────────────────────────────────────┘
        ▼ Nacos discovery: dubhe-user-center
┌─ user-center（SpringBoot :18090，多实例，= 平台唯一 OP/AS）────────┐
│ Spring Authorization Server：/oauth/authorize /oauth/token         │
│   /oauth/revoke /oauth/logout /oauth/userinfo /.well-known/*     │
│ 定制三处：密码登录+登录即注册过滤器 · 令牌定制器（注入 claims+RBAC scopes）│
│   客户端注册走 sys_client 表（JDBC RegisteredClientRepository）   │
│ 登录会话（Spring Session Redis）· JWKS 双 kid 轮换              │
└───┬──────────────┬─────────────────────────────┐
    ▼              ▼                             ▼
 MySQL user 库   Redis（共享）              令牌验签方（仅持公钥）：
 (sys_* 七表)     auth:refresh/auth:deny/       网关 jwt-auth（JWKS）· YiBot 复核
                  auth:user_tokens + session:*  （PyJWT algorithms=["RS256"]）

  OBO 委托链路不变：YiBot 调 MCP 携用户 access → 网关 RS256 验签 → scopes 行级判定
```

### YiBot 剥离后的依赖方向（`scripts/check_layering.py` 零违规）

```
api/routes/quota.py ──→ core/quota.py ──→ data/redis_client.py
api/deps/auth.py ──→ core/security.py（仅 verify_access + deny_key）──→ config/settings.py
                                              ✗ 不再引用 data/mysql/user_repository
                                              ✗ 不再引用 core/security 的签发函数
main.py：AuthRouter 拆出 → QuotaRouter（/user/quota 前缀不变）
```

## 存储设计

### MySQL 表变更

**新库 `user`**（`jdbc:mysql://localhost:3306/user`，utf8mb4，账号 `dubhe_user_center` 仅授 `user.*`）——七表：

| 表 | 用途 | 关键约束 |
|---|---|---|
| `sys_user` | 用户账本 | `mobile` 唯一；`hash_pwd` bcrypt cost 12；`disabled`；`must_change_pwd` |
| `sys_role` | 角色 | `code` 唯一；`builtin` 标记（内置 user/admin 不可删） |
| `sys_scope` | scope 字典（模板） | `template` 唯一；`high_risk`；`enabled` |
| `sys_role_scope` | 角色-scope 绑定 | `(role_id, scope_id)` 主键 |
| `sys_user_role` | 用户-角色绑定 | `(user_id, role_id)` 主键；`gmt_expire` 可空（NULL=永久） |
| `sys_client` | OIDC 客户端注册 | `client_id` 唯一；`redirect_uris` JSON 数组精确白名单；`require_pkce` 默认 1 |
| `sys_audit_log` | 管理操作审计 | `idx_admin_time(admin_uid, gmt_create)` |

**chatte 库**：DROP TABLE `user`；alembic 版本链重置（新 0001 起算，仅 `session`/`session_message`）。`session.user_id` 保留为字符串外部引用（无 FK / 无 JOIN，零改造）。

**种子数据（幂等）**：
- 角色 `user`（内置）：`weather:*:read`、`rights:{uid}:read`、`rights:{uid}:write`、`store:*:read`、`kb:*:read`——**对齐现状 `build_user_scopes()` 基线**；
- 角色 `kb_admin`：`user` 全集 + `kb:*:write`（替代原 `kb_admin` 列）；
- 角色 `admin`（内置）：`admin:user:read/write`、`admin:role:write`、`admin:scope:write`、`admin:client:write`、`admin:audit:read`；
- 客户端：`chatte`（redirect `http://localhost:5173/callback`，PKCE 强制）、`station`（redirect `http://localhost:5174/callback`，PKCE 强制）；
- 用户 `admin`：`mobile='admin'`、`hash_pwd=bcrypt('admin')`、角色 `admin`、`must_change_pwd=1`。

> 原 `user` 表的 `name/full_name/password/id_type/id_number/email` 历史列**不迁移**（无生产数据；`password` 明文列是 CR 红线）。`kb_admin` 列由角色替代。

### Redis 键空间

见 D5 表。`auth:deny:{jti}` 键名与 `deny_key()` 实现不变；`auth:user_tokens:{uid}` 为 **HASH（jti → 过期时刻秒）**——签发时写入成员，强制下线时遍历并**逐个校验剩余有效期**（防吊销到已过期成员，且 TTL 精确到成员级）。

## 接口契约

### 用户中心协议端点（标准格式，**不套业务响应包装**）

| 端点 | 用途 | 关键约束 |
|---|---|---|
| `GET /oauth/authorize` | 授权码入口 | client_id / redirect_uri 白名单精确匹配；`response_type=code`；**PKCE 强制 S256**；state 回传 |
| `POST /oauth/token` | 码换令牌 / 续期 | `grant_type=authorization_code` 或 `refresh_token`；RFC 6749 响应；refresh 白名单 GETDEL 原子 |
| `POST /oauth/revoke` | 令牌吊销（RFC 7009） | access → 写 `auth:deny:{jti}`；refresh → 删白名单 |
| `GET /oauth/logout` | RP-initiated 全局登出 | `id_token_hint` + `post_logout_redirect_uri` 白名单；销毁 AS 会话 |
| `GET /oauth/userinfo` | 用户信息 | 标准 claims |
| `GET /.well-known/openid-configuration` | 发现 | 标准元数据 |
| `GET /.well-known/jwks.json` | 公钥集 | 双 kid 并存（轮换期） |

标准令牌响应（RFC 6749）：

```json
{
  "access_token": "...", "refresh_token": "...", "token_type": "Bearer",
  "expires_in": 1800, "scope": "weather:*:read rights:1:read ...",
  "id_token": "..."
}
```

### 用户中心管理接口（**套业务响应包装** `{code,msg,data,trace_id}`）

| 接口 | 功能 | 管理权限要求 |
|---|---|---|
| `GET /admin/user/page`、`GET /admin/user/{id}` | 用户分页 / 详情 | `admin:user:read` |
| `POST /admin/user/{id}/disable`、`/enable` | 封禁 / 解禁（联动强制下线 + 会话销毁） | `admin:user:write` |
| `POST /admin/user/{id}/reset-password` | 重置密码（联动强制下线） | `admin:user:write` |
| `POST /admin/user/{id}/roles` | 绑定 / 解绑角色 | `admin:user:write` |
| `POST /admin/user/{id}/revoke` | 强制下线 | `admin:user:write` |
| `POST/PUT/DELETE /admin/role`、`PUT /admin/role/{id}/scopes` | 角色 CRUD 与 scope 绑定 | `admin:role:write` |
| `POST/PUT/DELETE /admin/scope` | scope 字典 CRUD（**高危二次确认**） | `admin:scope:write` |
| `GET /admin/client/page`、`POST/PUT/DELETE /admin/client` | OIDC 客户端注册 | `admin:client:write` |
| `GET /admin/audit/page` | 审计查询 | `admin:audit:read` |
| `POST /admin/password/change` | 管理员改密（首登强制改密同走此口） | 登录即可（自身） |

### 网关路由切换（DubheHub）

| 路由 | 原 upstream | 新 upstream | 模式变化 |
|---|---|---|---|
| `/oauth/**`、`/.well-known/**` | （无） | user-center | **新增** 直通限流 |
| `/portal/**` | （无） | user-center | **新增** 直通限流（AS 会话建立） |
| `/user/login`、`/user/token/refresh`、`/user/logout` | YiBot :8000 | **删除** | GW3 直通限流退役 |
| `/user/quota` | YiBot :8000 | **不变** | auth 模式不变 |
| `/admin/**` | （无） | user-center | **新增** auth + admin scope |
| `/chat/**`、`/rag/**`、`/agent/v1/**` | — | 不变 | 不变 |

用户路由验签：`algorithm=RS256`，公钥来源改 JWKS / 静态注入；**agent-token 路由维持 HS256 + 密钥 K**（两个签发权威不合并）。网关仍**不查** deny 黑名单（无状态验签语义不变）——吊销即时性由 YiBot 复核层守。

### YiBot 侧（剥离后）

**删除**：`POST /user/login`、`POST /user/token/refresh`、`POST /user/logout`、`/user/add`、`/user/detail/mobile`、`/user/delete/{mobile}`。
**保留**：`GET /user/quota`（拆出到 `api/routes/quota.py`，前缀仍 `/user`，入参与响应 `data{date,used,quota,remaining}` 不变）。
**不变**：`/chat/*`、`/rag/*` 的 Bearer 鉴权方式、claims 消费契约、统一响应包装与业务码段（40101 / 40102 / 40103 / 40104 / 40105 / 42901 / 50000）。

### Chatte 前端（登录链路改造，业务调用零改动）

| 改造点 | 内容 |
|---|---|
| 登录 | 移除 `/user/login` 表单提交 → 生成 `code_verifier` / `code_challenge(S256)` / `state` → 302 `/oauth/authorize` |
| 回调页 | 新增 `/callback` 路由：校验 state 防 CSRF → `POST /oauth/token` → 存令牌（access 内存 / refresh localStorage）→ 解码 `id_token` 取用户信息 |
| 续期 | `authFetch` 401 单飞逻辑**保留**，端点改 `POST /oauth/token`（`grant_type=refresh_token`），响应解析改标准 OAuth2 格式 |
| 登出 | `POST /oauth/revoke` + 可选 302 `/oauth/logout` |
| 业务请求 | **零改动**：`Authorization: Bearer <access>` 与 `{code,msg,data,trace_id}` 解析不变 |
| 错误处理 | 按 URL 前缀分流：`/oauth/*` 标准 `{error}` vs 业务 `{code}` |

## 数据迁移 & 灰度策略

1. **前置**：user-center 部署并注册 Nacos（`dubhe-user-center`:18090`）；`user` 库建表 + 七表种子脚本幂等执行；Station 门户部署（:5174）；
2. **迁移**（幂等脚本）：`chatte.user` 每行 → `user.sys_user`（`id` 平移保 uid 连续性；`kb_admin=1` → 绑 `kb_admin` 角色，否则绑 `user` 角色）；
3. **哈希校验**：以一条真实迁移哈希做 Python / Java 跨语言校验（D7）；
4. **删表**：`DROP TABLE chatte.user`；chatte 库 alembic 基线重置；
5. **切换**（无观察期）：网关先加 `/oauth/**`、`/admin/**` 路由并验证 → Chatte 切换登录链路 → **执行 YiBot 侧删除**（发布安全序：先验证新链路，再删旧通道）；
6. **密钥切换**：YiBot `.env` 换 `USER_CENTER_JWKS_URL`（或静态公钥），删 `JWT_SECRET` / `JWT_REFRESH_SECRET`；网关切 RS256；
7. **回滚**：见风险表。

## 风险点、降级、回滚方案

| 风险 | 影响等级 | 降级方案 | 回滚方式 |
|---|---|---|---|
| R1 RS256 切换后旧 HS256 令牌全量失效 | 中 | 未上线无生产数据，切换=重登即恢复 | 用户重新登录 |
| R2 user-center 成为全网登录单点 | 高 | 多实例 + Nacos 摘除；**公钥本地验签使存量 30min 令牌业务全可用**，故障半径仅「新登录」 | 网关临时放行登录路由 → 登录不可用但存量令牌业务不中断 |
| R3 Chatte 登录改造引入回归（回调页 / 两套错误格式） | 中 | 改造范围收敛在登录链路表内；`authFetch` 骨架保留；e2e（A1/A7）把关 | 回滚前端 base_url 与登录实现（旧通道已删 → 回退到上一版本前端） |
| R4 门户成为新攻击面（钓鱼 / XSS / CSRF） | 高 | 统一域名经网关；state 强制；SameSite=Lax + HttpOnly；redirect_uri 精确白名单 | 关闭门户路由 → 登录不可用 |
| R5 AS 会话 Cookie 跨域 | 高 | 会话 Cookie 落**网关统一域**（门户提交走网关 :19080） | 同 R4 |
| R6 bcrypt 前缀不兼容（`$2b$` vs `$2a$`） | 高 | TDD 显式验证一条迁移哈希（D7） | 迁移前用校验脚本拦截不兼容哈希 |
| R7 直连删除后脚本 / CI 取用户令牌困难 | 中 | 测试专用 grant 仅 test profile（D9） | 服务间流量走 agent-token，不受影响 |
| R8 令牌索引与黑名单不一致（实例故障漏写） | 中 | 索引仅加速；30min TTL 自然收敛 + 续期实时重算兜底 | 强制下线后等 TTL 自然过期 |
| R9 admin 弱口令爆破 | 高 | 首登强制改密 + 统一失败口径 + 网关直通限流 + 生产限源 | 禁用 admin 账号 |
| R10 测试基线数量下降引发「回归变弱」误判 | 低 | §8.3 口径声明：签发域用例迁 Java 侧承接；复核 / quota / 中间件用例保留且 RS256 后必须全绿 | — |
| R11 **删除连带面遗漏**（`api/user.py`、`alembic/env.py` 的 User 导入、7 个测试文件的 User 建表夹具） | 高 | 任务清单逐项勾验；`grep` 归零校验 | git tag 回退 |

## 监控、日志、告警

- **既有保留**：401 拒绝率分类计数、复核层拒绝计数（网关放行但后端拒绝的差值即吊销生效量）、legacy query 回退告警（归零为下线前置条件）、trace_id 贯穿；
- **新增（YiBot 侧）**：RS256 验签失败分类（签名无效 / 算法不符 / 过期 / kid 未命中）计数；JWKS 拉取失败与缓存命中计数；
- **新增（用户中心侧）**：授权端点 QPS 与 PKCE 校验失败数、令牌端点 QPS 与 `invalid_grant` 数（并发轮换风暴信号）、封号 / 强制下线次数、审计落库失败数（失败即阻断管理操作，需告警）；
- **告警**：审计落库失败 > 0、`invalid_grant` 突增、JWKS 不可达持续超阈值。

## CR 评审检查清单

🔴 **阻断项**

- YiBot 是否**零残留**签发域（`build_user_scopes` / `issue_token_pair` / `issue_access_only` / `rotate_refresh` / `hash_password` / `verify_password` / `decode_refresh_uid` 全部删除，`grep` 归零）；
- `chatte.user` 表是否真的 DROP，`api/user.py` / `user_repository` / `User` 模型 / `alembic/env.py` 的 User 导入 / 7 个测试文件的 User 建表夹具是否同批清理；
- YiBot 是否**不持任何可签发密钥**（`.env` / `config/settings.py` 的 `JWT_SECRET` / `JWT_REFRESH_SECRET` 删除，配置项改为 JWKS / 公钥来源）；
- 验签是否显式限定 `algorithms=["RS256"]`（禁裸 decode）；
- 业务面是否零改动（claims 集合、响应包装、业务码段、`/user/quota` 入参与响应）；
- `auth:deny:{jti}` 键名是否未变（YiBot 复核层零改动）；
- 删表后 uid 连续性是否保住（`sys_user.id` 平移）；
- bcrypt 跨语言哈希是否以真实迁移样本验证通过；
- 审计落库失败是否真的阻断管理操作；
- PKCE 是否强制 S256、redirect_uri 是否精确匹配（禁通配）；
- `admin/admin` 首登是否强制改密（服务端拦截，非仅前端引导）。

🟡 **优化建议项**

- 令牌端点 `invalid_grant` 的分实例聚合告警；
- 用户中心多实例下的 JWKS 双 kid 轮换演练；
- 测试专用 grant 的生产禁用开关纳入部署检查单。

## 上线步骤

1. user-center 部署 + Nacos 注册 + `user` 库建表 + 种子（幂等）；
2. Station 门户部署（:5174）+ `admin/admin` 首登改密；
3. 网关加 `/oauth/**`、`/.well-known/**`、`/portal/**`、`/admin/**` 路由（不删旧路由）；
4. 数据迁移脚本执行 + 哈希跨语言校验 + `DROP TABLE chatte.user` + alembic 基线重置；
5. Chatte 切换登录链路（授权码 + PKCE），业务调用零改动回归（A1 / A7）；
6. YiBot 侧删除执行（签发域 / 账本 / 脚本 / 配置）+ RS256 验签切换；
7. 网关删旧路由（`/user/login`、`/user/token/refresh`、`/user/logout`）+ 用户路由切 RS256；
8. 全量回归 + grep 归零校验 + `check_layering` 零违规 + 测试基线按新口径声明。

## 方案备注

- 本变更的 spec 与 task 落在本仓（user-center，建设方交付主体）；YiBot（剥离方）、DubheHub、Chatte、Station 的改动在各自仓执行，task 表逐仓标注归属；
- 与在途变更的边界：`access-auth`（`prod-arch-refactor`）与 `gateway-identity`（`unify-gateway`）——位于 **YiBot 仓** `openspec/changes/` 的在途变更——其**签发侧**语义被本变更取代：签发与账本迁至用户中心、YiBot 转为 RS256 资源服务器。两在途变更归档时按本变更的 spec 对齐，本变更**不**对其叠加 MODIFIED delta；
- 同仓 `design/全链路埋点指标监控技改.md` 的 user-center 埋点要求已并入本变更 D11 与 tasks 第 1 组（新建即带），不另立变更。
