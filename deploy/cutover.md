# 切换 runbook（decouple-user-center）

**目标**：切换过程中**任何时刻**都不出现「登录不可用 + 业务不可用」同时发生——
新链路先就位、旧链路后摘除（**先加后删**）。

## 切换序（design §上线步骤）

| # | 步骤 | 仓 | 验证命令 | 回滚 |
|---|---|---|---|---|
| 1 | user-center 部署 + Nacos 注册 + `user` 库建表 + 种子 | user-center | `./mvnw test`（含 `DataAcceptanceTest`） | 下线 user-center（此时无人依赖） |
| 2 | Station 门户部署（:5174）+ `admin/admin` 首登改密 | Station | `npm run build && npm test` | 下线 Station |
| 3 | 网关**加**路由（不删旧路由）：`PHASE=add sh deploy/register_prod_routes.sh` | DubheHub | `cd gateway-plugins && lua tests/run.lua`（`prod_route_contract_test`） | 删除新增路由（旧路由仍在） |
| 4 | 数据迁移 + 哈希跨语言校验 + `DROP TABLE chatte.user` + alembic 基线重置 | user-center / YiBot | `UserMigrationServiceTest` + `DataAcceptanceTest` + YiBot `tests/data/test_user_table_dropped.py` | 表已 DROP 不可回滚 → 须**先备份** chatte.user 再迁移 |
| 5 | Chatte 切登录链路（授权码 + PKCE），业务零改动回归 | Chatte | `npm test`（`business-contract.test.ts`） | 回滚前端构建产物（旧构建直发 `/user/login`，此时旧路由尚在） |
| 6 | YiBot 侧删除执行（签发域 / 账本 / 脚本 / 配置）+ RS256 验签切换 | YiBot | `.venv/bin/python -m pytest tests/ -q` | 回滚 YiBot 镜像（**旧登录路由此时已删** → 不可回滚，故步骤 6 必须在步骤 7 之前且用「先部署新 YiBot 再删旧路由」的顺序） |
| 7 | 网关**删**旧路由 + 用户路由切 RS256：`PHASE=switch sh deploy/register_prod_routes.sh` | DubheHub | `lua tests/run.lua`（`user_route_auth_test` + `prod_route_contract_test` + `rsa_verify_test`） | 重新注册旧路由（需 YiBot 回滚） |
| 8 | 全量回归 + grep 归零 + `check_layering` 零违规 + 测试基线按新口径声明 | 全部 | 见下方「验收矩阵」 | — |

## 端到端验收脚本（真实网关）

`user-center/deploy/e2e_gateway_usercenter.sh`——在**真实网关**上跑通全链路：

```bash
cd user-center
GW=http://127.0.0.1:19080 UC=http://127.0.0.1:18090 \
CLIENT_SECRET=e2e-client-secret MOBILE=13800008888 PASSWORD=admin \
sh deploy/e2e_gateway_usercenter.sh
```

覆盖 14 项断言：发现文档 / JWKS 直通 · 登录门户（AS 会话 Cookie）· 授权码 + PKCE 兑换 ·
**管理面经网关（网关自验签 RS256 + JWKS → 注入身份头 → 用户中心鉴权）** · 业务面验签 ·
两套算法不混用（agent-token 仍 HS256 + 密钥 K）。

前置：网关已起（`cd DubheHub/deploy && docker compose up -d`）、user-center 已在 18090 运行、
`PHASE` 已推进到目标阶段（`add` / `switch`）。

## 验收矩阵（14.2 / 14.3 / 14.4）

| 验收项 | 覆盖用例 | 仓 |
|---|---|---|
| A1 业务零改动 | `business-contract.test.ts`（4 例：Bearer 注入 / 业务码解析 / 单飞续期重放 / 统一结构） | Chatte |
| A3 claims 契约 | `TokenCustomizerTest`（7 例：sub/uid/mobile/role/scopes/type/jti + JWKS 离线验签） | user-center |
| A5 吊销即时性 | `TokenRevokeServiceTest`（deny 黑名单 TTL）+ YiBot `test_security.py`（`deny_key` 键名零改动 + 吊销复核 40104） | user-center / YiBot |
| A6 refresh 并发仅一次成功 | `TokenRevokeServiceTest#concurrentRefreshExchangeSucceedsOnlyOnce`（8 并发，仅一次成功） | user-center |
| A7 SSO 免密 + 全局登出 | `RpInitiatedLogoutTest`（3 例）+ `SsoSessionConsistencyTest`（4 例） | user-center |
| A9 登录即注册 + 统一 40105 | `LoginPortalControllerTest`（6 例） | user-center |
| A10 首登强制改密服务端拦截 | `AdminPasswordTest`（3 例）+ `AdminAuditTest`（审计失败阻断） | user-center |
| A11 数据面 | `DataAcceptanceTest`（6 例：无 user 表 / 七表 / 种子 / 账号库级隔离 / uid 连续性 / 迁移幂等） | user-center |

## 全量回归（14.5）

```bash
# user-center（JUnit5 + 真实 MySQL/Redis）
cd user-center && ./mvnw test                       # 128+ 项全绿

# YiBot（pytest）
cd YiBot && .venv/bin/python -m pytest tests/ -q    # 314 项全绿
cd YiBot && .venv/bin/python scripts/check_layering.py   # 零违规

# DubheHub（Lua 数据面 + JUnit5 控制面）
cd DubheHub/gateway-plugins && lua tests/run.lua   # 125 项全绿（本地可跑）
cd DubheHub/agent-gateway-control && ./mvnw test    # 96 项全绿（**需 etcd**：起 deploy/docker-compose.yml）

# Chatte / Station（vitest）
cd Chatte && npm test                               # 14 项全绿
cd Station && npm test                              # 13 项全绿
```
