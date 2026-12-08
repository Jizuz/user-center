# 部署说明

## SkyWalking java-agent（新建即带）

依据 `design/全链路埋点指标监控技改.md` §6.3 / §7.1：user-center **新建即带**
SkyWalking java-agent（与 mcp-servers / DubheHub 控制面同款接入），覆盖 HTTP /
JDBC / 工具方法 span。

启动时挂载（agent jar 由部署侧提供，路径经环境变量注入）：

```bash
java -javaagent:/opt/skywalking/agent/skywalking-agent.jar \
     -Dskywalking.agent.service_name=dubhe-user-center \
     -Dskywalking.collector.backend_service=${SW_COLLECTOR_ADDR} \
     -jar user-center.jar
```

| 环境变量 | 说明 | 默认值 |
| --- | --- | --- |
| `SW_COLLECTOR_ADDR` | SkyWalking OAP 地址 | 无（未配置则不挂 agent） |
| `SW_AGENT_PATH` | agent jar 路径 | `/opt/skywalking/agent/skywalking-agent.jar` |

trace_id 与平台既有 `X-Request-Id` 对齐：网关注入的 `X-Request-Id` 贯穿
APISIX → user-center → veritas 事件明细，实现三向关联（SW 追踪 / 应用事件日志 / 网关审计）。

## Nacos 注册

服务名 `dubhe-user-center`，端口 `18090`：

```bash
export NACOS_ADDR=127.0.0.1:8848
export NACOS_NAMESPACE=public
export NACOS_GROUP=DUBHE_GROUP
```

## 数据库 / Redis

```bash
export MYSQL_HOST=127.0.0.1
export MYSQL_PORT=3306
export MYSQL_DB=user
export MYSQL_USER=dubhe_user_center     # 仅授 user.* 库级权限
export MYSQL_PASSWORD=...
export REDIS_HOST=127.0.0.1
export REDIS_PORT=6379
export REDIS_PASSWORD=...
```

## 指标抓取

`/actuator/prometheus` **内网隔离**：不经网关外暴，仅 veritas 内网可达。

```bash
curl http://127.0.0.1:18090/actuator/prometheus
```

指标导出已显式开启（`management.defaults.metrics.export.enabled=true`），
不依赖框架默认值。

## 协议端点

| 端点 | 说明 |
| --- | --- |
| `GET /oauth/authorize` | 授权码入口（强制 PKCE S256） |
| `POST /oauth/token` | 码换令牌 / 刷新令牌轮换 |
| `POST /oauth/revoke` | 令牌吊销 |
| `GET /oauth/logout` | RP-initiated 全局登出 |
| `GET /oauth/userinfo` | 用户信息 |
| `GET /.well-known/openid-configuration` | OIDC 发现文档 |
| `GET /.well-known/jwks.json` | 公钥集（双 kid 并存） |


## 本地开发库（:13306）

`deploy/dev-mysql.sh` 管理本地开发用 MySQL 实例（独立数据目录，不与本机 3306 的实例混用）：

```bash
sh deploy/dev-mysql.sh init      # 初始化数据目录（首次）
sh deploy/dev-mysql.sh start     # 启动（前台；后台请用 nohup / tmux）
sh deploy/dev-mysql.sh accounts  # 造账号与库（uc_admin 全权限；dubhe_user_center 仅 user.*）
sh deploy/dev-mysql.sh status    # 查看状态
```

> **数据目录不要放 /tmp**：macOS 会清理 3 天未访问的 /tmp 内容——2026-12-09 开发库
> 就因数据目录在 `/tmp/uc-mysql` 被静默删除（表现为「测试报 JDBC Communications link
> failure」，实则整个联调库连同账号数据一起消失）。默认落在 `~/.local/uc-mysql`。
