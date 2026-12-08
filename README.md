# user-center · 平台统一用户中心

**Dubhe 多 Agent 医疗问诊平台唯一的 OpenID Provider / Authorization Server**——
身份域权威：登录、签发、续期、吊销全链路收口；平台所有用户令牌（RS256）的唯一签发方，
验签方（网关 / YiBot）只持 JWKS 公钥、无任何私钥。

技术栈：Java 17 · Spring Boot 3.3.4 · Spring Authorization Server 1.3.2 · Spring Security 6.3.3 ·
Spring Data JPA（MySQL `user` 库，Flyway 幂等迁移）· Spring Session Redis · Nacos（服务名 `dubhe-user-center`，:18090）

> 平台全景（本服务在其中的位置）见 [`design/最终设计方案.md`](design/最终设计方案.md) §2 / §3。

## 1. 设计要素

### 1.1 职责边界

| 职责 | 说明 |
| --- | --- |
| SSO 登录门户 | 全网唯一登录入口（登录即注册）；AS 会话经 Spring Session Redis 多实例共享 |
| 授权码 + PKCE | PKCE 强制 S256；`redirect_uri` 精确白名单（禁通配） |
| 令牌签发 / 续期 / 吊销 | access（RS256，30min）+ refresh（7d，GETDEL 原子轮换）+ id_token |
| RBAC | 角色 → scope 模板 → `{uid}` 插值 → access scopes；scopes 由用户授权决定，非 client 请求 |
| 封号 / 强制下线 | 活跃令牌全部吊销 + AS 会话销毁，即时生效 |
| 管理面 | 用户 / 角色 / scope / 客户端 / 审计 / 改密 六面；管理写操作强制审计落库（失败阻断） |
| 公钥发布 | JWKS 双 `kid` 并存支持轮换；验签方只持公钥 |

### 1.2 核心设计决策

| # | 决策点 | 定稿结论与理由 |
| --- | --- | --- |
| 1 | 签发权威唯一 | 用户令牌 RS256：私钥只在本服务，网关 / YiBot 凭 JWKS 公钥离线验签；服务身份令牌（HS256）由网关控制面另签——**两个签发权威不合并、不混用算法** |
| 2 | 全量 OIDC 协议化 | 授权码 + PKCE S256 强制（公开客户端免 secret）；前端不收集密码；一次性数据迁移完成后旧登录链路整体拆除，不做双轨 |
| 3 | 登录即注册 | 门户唯一登录入口，新用户首次登录即建档，无独立注册流（医疗问诊平台无自注册诉求） |
| 4 | JWKS 双 `kid` 轮换 | 新钥签发、旧钥验签并存，轮换零停机；生产用**固定密钥库**（`kid` 由密钥材料派生，重启不变、多实例一致），未配置时本地自动生成（仅开发用，重启 `kid` 变化） |
| 5 | refresh 原子轮换 | Redis **GETDEL** 原子取出即失效（一次一用，天然防重放）；未命中=单飞过期（40104）；吊销即时性由 deny 黑名单 TTL + YiBot 复核层兜底 |
| 6 | RBAC scope 模板 | scope 形如 `{domain}:{resource_id}:{action}`，模板中 `{uid}` 按持有人插值；scopes 来自**用户授权**而非 client 请求（防提权） |
| 7 | 会话可反查 | Spring Session Redis **indexed** 仓储（Boot 3.3 默认是无索引的）——按主体名反查会话，强制下线销毁登录会话、`id_token` 的 `sid` claim 均依赖它 |
| 8 | 审计强一致 | 管理写操作审计落库失败即整单失败（`AuditWriteFailedException`），不留"改成功审计丢"的窗口 |
| 9 | 协议 / 业务双格式 | `/oauth/*`、`/.well-known/*` 返回**标准 OIDC 格式**（不套业务包装，保证生态库直连可用）；`/admin/**` 沿用平台业务包装 `{code, msg, data, trace_id}` |
| 10 | 首登强制改密 | 种子 `admin/admin` 带 `must_change_pwd=1`，登录即被 `MustChangePasswordFilter` 拦截强制改密 |
| 11 | 账号最小权限 | 应用账号仅授 `user.*` 库级权限；迁移账号独立（一次性可跨库读 `chatte` 库，迁移完成即吊销）——账号隔离本身是被测项 |
| 12 | 可观测新建即带 | Micrometer 指标导出**显式开启**（Boot 3.3 起不依赖框架默认）+ SW java-agent + `EventLogger` JSON 事件（schema 对齐 YiBot `{event, trace_id, ts, dims}`，敏感字段自动脱敏） |
| 13 | 测试 grant 隔离 | `testtoken` 专用 grant 仅 `@Profile("test")` 激活，生产永不暴露 |

---

## 2. 流程架构

### 2.1 平台位置（身份域视角）

```
 Chatte :5173(用户端 RP)   Station :5174(用户中心门户 RP)
        │ ①跳转 /oauth/authorize          │ 登录门户 / 管理台前端
        ▼                                 ▼
 ┌─ APISIX :19080 ── 平台唯一入口（R27-R30）────────────────┐
 │ R27 /oauth/*        ─ 直通（免鉴权 + IP 限流）─┐          │
 │ R28 /.well-known/*  ─ JWKS 公钥拉取（验签方轮询）├─► user- │
 │ R29 /portal/*       ─ 登录门户页            │    center  │
 │ R30 /admin/**       ─ auth 模式管理面       ┘   :18090    │
 │ auth 模式：jwt-auth 用 R28 拉取的 JWKS 公钥离线验签          │
 │（RS256 私钥永不离开本服务；网关无状态、不查 AS）              │
 └────────┬──────────────────────────────────────────────────┘
          ▼ ③业务请求 Bearer{access}
      YiBot :8000 ── 复核层：auth:deny:{jti} 黑名单（吊销即时性兜底）
```

> 网关验签**不回源**本服务（无状态）；吊销即时性由「deny 黑名单 Redis TTL = 令牌剩余寿命
> + YiBot 复核」补齐——三段式责任见《用户中心剥离技改》§令牌生命周期。

### 2.2 OIDC 登录全链路（授权码 + PKCE）

```
 Chatte(RP)            APISIX(R27)         user-center(AS)        YiBot(资源方)
    │ ①生成 code_verifier / challenge          │                     │
    │ ②跳 /oauth/authorize?client_id&redirect_uri│                   │
    │ ─────────► 直通 ─────────────────────► 登录门户(登录即注册)      │
    │                                         AS 会话(Redis 共享)     │
    │ ◄── ③ 302 redirect?code=…&state=… ──────                       │
    │ ④ POST /oauth/token (code + verifier) ─► 签发(RS256)          │
    │ ◄── access(30min) + refresh(7d) + id_token(sid)               │
    │ ⑤ Bearer access ──业务请求──► R25 auth 模式验签(JWKS 公钥) ──► │ ⑥复核
    │                                                                 │ deny:{jti}
    │ ⑦ refresh 轮换：POST /oauth/token(refresh)──► GETDEL 原子一次一用│
```

要点：②处 AS 会话建立后，同浏览器内**其他 RP 发起登录走静默授权**（不重复输密码，
SSO 语义的来源）；④中 `code` 一次性短时效；⑦轮换失败（白名单 miss）即 40104 单飞过期。

### 2.3 令牌生命周期

```
 签发                     续期（POST /oauth/token, grant=refresh）        吊销
 ────                    ─────────────────────────────────────         ────
 access  RS256 30min      refresh:7d 存 Redis 白名单              POST /oauth/revoke
   ├ jti（吊销锚点）       ① GETDEL 原子取出（取出即失效）            ├ deny:{jti} TTL=剩余寿命
   ├ sub/uid/mobile       ② 命中 → 签发全新 access+refresh 对        └ 封号(disable)：
   ├ role/scopes[{uid}]   ③ miss → 40104 单飞过期                        全部活跃令牌吊销
   └ type=user（区别          （旧 refresh 永不再有效）                    + AS 会话销毁
     于网关服务令牌）                                                    （indexed 反查 → 强制下线）
 id_token  含 sid（会话标识，全局登出用）
```

### 2.4 代码模块结构

```
 com.user
 ├─ config/          AuthorizationServerConfig(端点/授权规则) · JwkSourceConfig(双 kid 轮换)
 │                   SecurityConfig · AuthorizationServiceConfig · JdbcTemplateConfig
 ├─ portal/          LoginPortalController(登录门户) · UserAccountService(登录即注册)
 ├─ security/        UserTokenCustomizer(claims: uid/role/scopes/jti) ·
 │                   UserRefreshTokenGenerator(GETDEL 轮换) · SigningKeyManager ·
 │                   RefreshTokenCodec · PostLogoutRedirectGuard ·
 │                   └ testtoken/( @Profile("test") 测试专用 grant )
 ├─ service/         RbacScopeService(角色→scope 模板→{uid} 插值) ·
 │                   RedisRefreshWhitelistAuthorizationService(白名单) ·
 │                   TokenRevokeService · UserMigrationService(一次性迁移) ·
 │                   SeedRunner/SeedService(幂等种子)
 ├─ admin/           六管理面 Controller(user/role/scope/client/audit/password) ·
 │                   MustChangePasswordFilter(首登拦截) ·
 │                   AuditWriteFailedException(审计强一致) · AdminSecurityConfig
 ├─ repository/      SysClientRegisteredClientRepository(sys_client → RegisteredClient)
 ├─ observability/   EventLogger(JSON 事件 + 敏感字段脱敏)
 └─ api/             ApiResponse{code, msg, data, trace_id}
```

数据库：MySQL `user` 库（Flyway 幂等迁移 `V1-V4`：建表 → client 列 →
oauth2_authorization → 审计高风险标记）；Redis 键空间：
`spring:session:*`（AS 会话）· refresh 白名单 · `auth:deny:{jti}`（吊销黑名单，与 YiBot 共读）。

---

## 3. 配置使用

### 3.1 前置依赖

| 组件 | 用途 | 说明 |
| --- | --- | --- |
| MySQL 8.x | 权威库 `user` | 应用账号**仅授 `user.*` 库级权限**（最小权限是被测项） |
| Redis | AS 会话 / refresh 白名单 / deny 黑名单 | 多实例共享；`spring:session` 命名空间 |
| Nacos | 服务发现 | 服务名 `dubhe-user-center`，网关据此路由 R27-R30 |
| SkyWalking OAP（可选） | 追踪 | 未配置 `SW_COLLECTOR_ADDR` 则不挂 agent，其余功能不受影响 |

### 3.2 环境变量（完整清单即 `.env.example`，密钥仅经环境变量注入、禁止入库）

| 变量 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- |
| `NACOS_ADDR` / `NACOS_NAMESPACE` / `NACOS_GROUP` | 生产必填 | `127.0.0.1:8848` / `public` / `DUBHE_GROUP` | 服务发现注册 |
| `MYSQL_HOST` / `MYSQL_PORT` / `MYSQL_DB` | 生产必填 | `127.0.0.1` / `3306` / `user` | 权威库连接 |
| `MYSQL_USER` / `MYSQL_PASSWORD` | 必填 | `dubhe_user_center` / — | 应用账号（仅 `user.*` 权限） |
| `REDIS_HOST` / `REDIS_PORT` / `REDIS_DB` | 生产必填 | `127.0.0.1` / `6379` / `0` | 会话与令牌状态 |
| `REDIS_PASSWORD` | 视环境 | 空 | |
| `USER_CENTER_ISSUER` | 生产必填 | `http://127.0.0.1:18090` | OIDC issuer，**须与网关对外域名一致**（签出的令牌 iss 与发现文档都取它） |
| `USER_CENTER_KEYSTORE` | 生产必填 | 空 | RS256 **固定密钥库**文件路径（挂载，不得落文件）；为空＝开发期自动生成（每次启动新 `kid`） |
| `USER_CENTER_KEYSTORE_PASSWORD` | 生产必填 | 空 | 密钥库口令 |
| `USER_CENTER_KEY_ALIAS` | 可选 | `user-center-signing` | 签发用别名；密钥库内**其余别名**作为历史公钥一并发布（旧令牌验签用） |
| `USER_CENTER_KEY_PASSWORD` | 可选 | 同库口令 | 密钥口令 |
| `USER_CENTER_MIGRATION_URL` / `_USER` / `_PASSWORD` | 仅迁移期 | 空 | 一次性数据迁移账号（可跨库读剥离方 `chatte` 库，**迁移完成即吊销**） |
| `USER_CENTER_PORTAL_UI_URL` | 可选 | 空 | 门户 UI 外置地址（前端仓托管的登录页，如 Station 的 `/login`）；未配置时 AS 用内置登录表单兜底 |
| `SW_COLLECTOR_ADDR` | 可选 | 空 | 配置即挂 SW java-agent |
| `SW_AGENT_PATH` | 可选 | `/opt/skywalking/agent/skywalking-agent.jar` | agent jar 路径 |

### 3.3 启动

```bash
# 本地开发
cp .env.example .env        # 填入本机 MySQL/Redis/Nacos
./mvnw test                 # 全量测试（见 §5）
./mvnw spring-boot:run      # 启动（:18090，自动跑 Flyway + 幂等种子）

# 生产（SkyWalking agent 由启动命令挂载，见 deploy/README.md）
java -javaagent:${SW_AGENT_PATH} \
     -Dskywalking.agent.service_name=dubhe-user-center \
     -Dskywalking.collector.backend_service=${SW_COLLECTOR_ADDR} \
     -jar user-center.jar
```

健康检查：`curl http://127.0.0.1:18090/actuator/health`（经 Nacos 注册后网关据此探活）。

**全系统启动顺序（自底向上）**——user-center 是身份域，必须在「网关」之后、「前端」之前：

```
1. MySQL :13306（开发库，deploy/dev-mysql.sh）+ Redis :6379
2. DubheHub 网关 :19080（docker compose）+ 控制面 :18081
3. user-center :18090   ← 本系统（AS / 管理面）
4. YiBot :8000 · HolaRAG :8080 · mcp-servers :8090（业务侧，依赖本系统的令牌）
5. Chatte :5173 · Station :5174（前端，依赖本系统的授权端点）
```

> 网关的 JWKS 地址指向本系统；本系统重启后 **kid 不变**（固定密钥库），
> 网关 300s 的 JWKS 缓存不会因此失效——旧令牌照常验签。

**本地开发库**：独立 MySQL 实例（:13306），数据目录落在 `~/.local/uc-mysql`
（**不要放 /tmp**——macOS 会清理 3 天未访问的 /tmp）：

```bash
sh deploy/dev-mysql.sh init && sh deploy/dev-mysql.sh accounts   # 首次
sh deploy/dev-mysql.sh start                                     # 起实例
```

### 3.4 固定签名密钥库（RS256）

签名私钥由本仓 `SigningKeyManager` 持有（**不是** Spring Boot 的 `jwks.key-pair`——
自定义 `JWKSource` 优先，application.yml 中已注明其配置不生效）。

配置密钥库后：

- **kid 由密钥材料派生**（RFC 7638 指纹）→ **重启不变、多实例一致**；
  网关 JWKS 缓存（300s）不再因用户中心重启而失效（旧令牌照常验签）；
- 密钥库内**其余别名**作为历史公钥一并发布 → 轮换跨重启不丢。

生成（每个环境一份，**不得入库**）：

```bash
keytool -genkeypair -alias user-center-signing -keyalg RSA -keysize 2048 \
  -sigalg SHA256withRSA -dname "CN=user-center-signing, OU=user-center, O=dubhe" \
  -keystore deploy/keystore/user-center-signing.p12 -storetype PKCS12 \
  -storepass <库口令> -keypass <密钥口令> -validity 3650
```

启动注入（**生产用绝对路径**挂载密钥库；本地开发可用仓库内相对路径）：

```bash
# 生产：密钥库由运维挂载到容器内（只读），口令经环境变量注入
export USER_CENTER_KEYSTORE=/opt/user-center/keystore/signing.p12
export USER_CENTER_KEYSTORE_PASSWORD=<库口令>
export USER_CENTER_KEY_ALIAS=user-center-signing
export USER_CENTER_KEY_PASSWORD=<密钥口令>
```

> 密钥库文件**不得入库**（`.gitignore` 已排除 `deploy/keystore/` 与 `*.p12` / `*.jks`）；
> 每个环境一份，口令不得复用。

**轮换**：密钥库模式下不支持运行时换钥（`rotate()` 明确拒绝——运行时换出的随机密钥
重启即丢）。轮换流程：① 在密钥库中新增别名（如 `user-center-signing-prev`）；
② 改 `USER_CENTER_KEY_ALIAS` 指向新别名并重启 → 新钥签发、旧别名自动作为历史公钥发布；
③ 待旧令牌全部过期后移除旧别名。

### 3.5 种子数据与首次登录

启动即幂等写入种子（`SeedRunner`，重复启动不重复造）：

| 种子 | 内容 |
| --- | --- |
| 角色 `kb_admin` | user 全集 + `kb:*:write`（知识库管理员） |
| 角色 `admin`（内置） | `admin:user:read/write`、`admin:role:write`、`admin:scope:write`、`admin:client:write`、`admin:audit:read` |
| 客户端 `chatte` / `station` | `redirect_uri` 精确白名单 + 强制 PKCE（新 RP 须在管理台登记后才可发起登录） |
| 用户 `admin` | bcrypt(cost 12) 明文 `admin` + 角色 admin + **`must_change_pwd=1`** |

**首次登录**：浏览器开 Station 门户（经网关 `R29 /portal/*`）→ `admin/admin` 登录 →
被 `MustChangePasswordFilter` 拦截强制改密 → 改完即以管理员身份进入管理台。

### 3.6 管理端点（经网关 `R30 /admin/**`，`@PreAuthorize` + 管理审计）

| 端点 | 能力 |
| --- | --- |
| `GET /admin/user/page` · `GET /admin/user/{id}` | 用户查询 |
| `POST /admin/user/{id}/disable` / `enable` / `revoke` | 封号（令牌全吊销+强制下线）/ 解封 / 单令牌吊销 |
| `GET /admin/role` · `GET /admin/role/{id}` · `POST /admin/role` · `PUT /admin/role/{id}` · `PUT /admin/role/{id}/scopes` | 角色 CRUD 与 scope 模板绑定 |
| `GET /admin/scope` · `POST /admin/scope` · `PUT /admin/scope/{id}` | scope 词表管理 |
| `GET /admin/client/page` · `GET /admin/client/{clientId}` · `POST /admin/client` · `PUT /admin/client/{clientId}` | RP 客户端登记（redirect 白名单 / PKCE） |
| `GET /admin/audit/page` | 管理审计查询（含高风险标记） |
| `POST /admin/password/change` | 管理员改密 |

管理写操作（封号 / 角色 / 客户端 / scope 等）**强制审计落库，审计失败即整单失败**。

### 3.7 应用如何接入（两类接入方）

**① 前端 RP（如 Chatte / Station）——授权码 + PKCE**：

1. 管理台登记客户端（`client_id`、`redirect_uri` 精确白名单，强制 PKCE）；
2. 登录：生成 `code_verifier` + `S256 challenge` → 跳
   `GET /oauth/authorize?client_id&redirect_uri&code_challenge&code_challenge_method=S256&state`；
3. 回调拿 `code` → `POST /oauth/token`（`grant_type=authorization_code` + `code_verifier`）；
4. 携 `Bearer {access}` 访问业务；401 时用 `refresh_token` 轮换（一次一用）；
5. 登出走 `GET /oauth/logout`（RP-initiated，`id_token` 的 `sid` 销毁 AS 会话）。

**② 验签方（网关 / YiBot）——只消费公钥，不接入协议**：

- 网关 `jwt-auth`：拉取 `GET /.well-known/jwks.json`（双 `kid` 并存，轮换零停机）离线验签；
- YiBot 复核层：读共享 Redis `auth:deny:{jti}`（本服务吊销时写入，TTL=令牌剩余寿命）；
- **任何验签方都不持有私钥，吊销不依赖回源**。

### 3.8 联调与切换

- 端到端联调（网关 × user-center 全链路）：`deploy/e2e_gateway_usercenter.sh`；
- 剥离切换 runbook（先加后删、任一时刻登录与业务不同时不可用、逐步回滚项）：
  [`deploy/cutover.md`](deploy/cutover.md)；
- 网关路由注册实测（R27-R30 定义）：DubheHub 仓 `deploy/register_prod_routes.sh`。

### 3.9 登录账号与平台管理员

| 账号 | 口令 | 说明 |
|---|---|---|
| `admin` | `admin` | **平台管理员**（种子内置，绑定 `admin` 角色 + 全部 admin scope）；**首登强制改密**（`must_change_pwd=1`），登录后直接被引导到改密页 |
| 11 位手机号 | 自设 | 普通用户；**未注册的手机号登录即建户**（登录即注册） |

账号口径：

- **手机号**：自助注册（登录即注册）；
- **系统账号**（如 `admin`）：**已登记**才可登录——未登记的非手机号账号返回 `40106 账号格式非法`
  （不建垃圾账号）；
- 首登强制改密由**服务端**兜底（`/admin/**` 写操作返回 `40302`），访问令牌另带
  `must_change_pwd` 声明，前端据此**主动**跳改密页。

访问令牌携带的声明（前端据此分流与展示）：

| 声明 | 用途 |
|---|---|
| `uid` / `mobile` / `role` | 身份与角色 |
| `name` | 展示「当前登录人」（管理台顶栏） |
| `must_change_pwd` | 首登强制改密分流 |
| `scopes` | 用户 RBAC 计算出的授权范围 |

**测试库与联调库隔离**（design D30）：外部模式下测试一律落在**独立 schema**
（默认 `<联调库>_test`，可用 `TEST_MYSQL_SCHEMA` 覆盖），由管理账号自动建库并授权。
此前测试直接跑在联调库 `user` 上——Flyway 迁移 + 幂等种子会重写
`sys_client.client_secret`、冲掉验收账号的角色绑定，表现为「昨天还能用的联调环境，
今天令牌兑换报 `invalid_client`」。联调库不再被测试触碰。
---

## 4. 协议端点

| 端点 | 说明 |
| --- | --- |
| `GET /oauth/authorize` | 授权码入口（强制 PKCE S256） |
| `POST /oauth/token` | 码换令牌 / 刷新令牌轮换 |
| `POST /oauth/revoke` | 令牌吊销（RFC 7009） |
| `GET /oauth/logout` | RP-initiated 全局登出 |
| `GET /oauth/userinfo` | 用户信息 |
| `GET /.well-known/openid-configuration` | OIDC 发现文档 |
| `GET /.well-known/jwks.json` | 公钥集（双 `kid` 并存） |

> 协议端点返回**标准格式**（不套业务响应包装）；`/admin/**` 管理接口沿用
> `{code, msg, data, trace_id}` 业务包装。

### 4.1 对外契约一览（谁调、怎么鉴权、返回什么）

| 端点 | 调用方 | 鉴权 | 成功响应 | 失败形态 |
| --- | --- | --- | --- | --- |
| `GET /oauth/authorize` | 浏览器（RP 前端跳转） | AS 会话 Cookie | 302 → `redirect_uri?code=...&state=...` | 302 → 门户 UI / 内置表单 |
| `POST /oauth/token` | RP 前端 / 服务端 | `client_id` + PKCE（公共客户端免密钥） | `{access_token,refresh_token,token_type,expires_in}` | `{error,error_description}`（RFC 6749） |
| `POST /oauth/revoke` | RP 前端 | `client_id` | 200 空体 | `{error,...}` |
| `GET /oauth/logout` | 浏览器 | AS 会话 | 302 → 登出回跳白名单 | 白名单外**拒绝跳转** |
| `GET /oauth/userinfo` | RP 后端 | `Bearer` | `{sub,name,preferred_username,role,scopes}` | `401` |
| `GET /.well-known/openid-configuration` | 浏览器 / 网关 | 无 | OIDC 发现文档 | — |
| `GET /.well-known/jwks.json` | 网关 / YiBot | 无 | `{keys:[{kid,kty,n,e,alg,use}]}`（**只含公钥**） | — |
| `POST /portal/login` | 门户 UI（Station 或 AS 内置表单） | 凭据 | 302 + `Set-Cookie: SESSION` | `{code:40105,msg,data,trace_id}` |
| `GET /admin/**` | 管理台（Station） | `Bearer` + admin scope | `{code:0,msg,data,trace_id}` | `40301` 权限不足 / `40302` 须先改密 |

**令牌声明**（access，RS256）：`sub`(=uid 字符串) · `uid` · `mobile` · `name` · `role` ·
`must_change_pwd` · `scopes`(数组) · `type=access` · `scope`(空格分隔)。
网关读 `sub/exp/scopes`；YiBot 复核读 `type/jti/uid/mobile/role`；前端读 `name/must_change_pwd` 做界面分流。

**业务码**：`0` 成功 ｜ `40101` 未认证 ｜ `40105` 凭据错误（不区分账号存在性）｜
`40106` 账号格式非法 ｜ `40301` 管理权限不足 ｜ `40302` 尚需修改初始口令 ｜ `50000` 系统错误。

### 4.2 调用示例

```bash
# ① 门户登录（建立 AS 会话；Cookie 落网关同域）
curl -i -c jar -X POST http://127.0.0.1:19080/portal/login \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'mobile=13800008888' --data-urlencode 'password=admin'

# ② 授权（带会话 → 拿授权码）
curl -i -b jar -c jar \
  "http://127.0.0.1:19080/oauth/authorize?response_type=code&client_id=station\
&redirect_uri=http%3A%2F%2Flocalhost%3A5174%2Fcallback&scope=openid&state=S\
&code_challenge=CH&code_challenge_method=S256"

# ③ 换令牌（公共客户端：只带 client_id + PKCE）
curl -X POST http://127.0.0.1:19080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' --data-urlencode 'code=CODE' \
  --data-urlencode 'code_verifier=VERIFIER' \
  --data-urlencode 'redirect_uri=http://localhost:5174/callback' \
  --data-urlencode 'client_id=station'

# ④ 管理面（Bearer）
curl -s http://127.0.0.1:19080/admin/user/page -H "Authorization: Bearer $ACCESS_TOKEN"
```


## 5. 测试

测试基线：**158/158**（JUnit5 + 真实 MySQL/Redis 集成）。

集成测试跑**真实 MySQL**（迁移脚本、唯一索引 / JSON 列、账号库级权限都必须跑在真库上）。
两种方式：

| 方式 | 前提 | 命令 |
| --- | --- | --- |
| 外部 MySQL | 本机或 CI 已备好 MySQL | 设 `TEST_MYSQL_*` 环境变量后 `./mvnw test` |
| Testcontainers | 可访问 Docker socket | 直接 `./mvnw test`（自动拉起 `mysql:8.0`） |

> 测试**不连 Nacos**（surefire 已设 `spring.cloud.nacos.discovery.enabled=false`）：
> 发现客户端初始化会做主机名反查，无 DNS 的环境里会阻塞数分钟。测试只需本地 MySQL/Redis。

外部 MySQL 方式的环境变量：

```bash
export TEST_MYSQL_URL="jdbc:mysql://127.0.0.1:3306/user?useUnicode=true&characterEncoding=UTF-8&connectionCollation=utf8mb4_unicode_ci&serverTimezone=Asia/Shanghai"
export TEST_MYSQL_USER=dubhe_user_center        # 应用账号：仅 user.*
export TEST_MYSQL_PASSWORD=...
export TEST_MYSQL_ADMIN_USER=uc_admin           # 管理账号：建库 / 授权 / 造源表
export TEST_MYSQL_ADMIN_PASSWORD=...
export TEST_MYSQL_SCHEMA=user_test              # 可选：测试库名（默认 <联调库>_test）
```

> 账号隔离本身是被测项：应用账号对 `chatte` 库**无任何权限**，跨库直连须被拒。

> 本地开发库（:13306）由 `deploy/dev-mysql.sh` 管理，数据目录落在 `~/.local/uc-mysql`
> ——**不要放 /tmp**（macOS 会清理 3 天未访问的 /tmp，开发库曾因此被静默删除）。


## 6. 可观测

新建即带三件套（详见 [`deploy/README.md`](deploy/README.md) 与
[`design/全链路埋点指标监控技改.md`](design/全链路埋点指标监控技改.md) §6.3）：

| 件 | 说明 |
| --- | --- |
| Micrometer 指标 | `/actuator/prometheus` **内网隔离**（不经网关外暴，仅 veritas 内网可达）；指标导出显式开启 |
| SkyWalking java-agent | 覆盖 HTTP / JDBC / 工具方法 span；`trace_id` 与网关注入的 `X-Request-Id` 对齐，三向关联 |
| `EventLogger` 事件 | JSON `{event, trace_id, ts, dims...}`（对齐 YiBot schema，敏感字段自动脱敏），登录/签发/吊销/管理写全覆盖 |

## 7. 文档与变更管理

- [`design/最终设计方案.md`](design/最终设计方案.md) —— 平台级收口：全景架构 / 流程 / 决策（V1.0）
- [`design/用户中心剥离技改.md`](design/用户中心剥离技改.md) —— 身份域剥离方案（V1.1）
- [`design/全链路埋点指标监控技改.md`](design/全链路埋点指标监控技改.md) —— 全链路埋点指标监控方案（V1.2）
- [`deploy/README.md`](deploy/README.md) —— 部署参数（Nacos / MySQL / Redis / SW agent / 指标抓取）
- [`deploy/cutover.md`](deploy/cutover.md) —— 剥离切换 runbook（先加后删）

OpenSpec 变更管理：[`openspec/changes/`](openspec/changes/) ——
进行中与已归档变更。当前：`decouple-user-center`。
