#!/bin/sh
# 本地开发用 MySQL 实例（:13306）——建库、起服务、造账号。
#
# 为什么不用 Docker：本地 Docker 的 socket 在沙箱/受限环境里不可用；
# 为什么不用 /tmp：**macOS 会清理 3 天未访问的 /tmp 内容**——数据目录放 /tmp
# 会被悄悄删掉（2026-12-09 就这么丢过一次开发库）。故默认落在 ~/.local/uc-mysql。
#
# 用法：
#   sh deploy/dev-mysql.sh init     # 初始化数据目录（首次）
#   sh deploy/dev-mysql.sh start    # 启动（前台；后台请用 nohup 或 tmux）
#   sh deploy/dev-mysql.sh accounts # 重建账号与库（实例已在跑时）
#   sh deploy/dev-mysql.sh status   # 查看状态
set -e

DD="${UC_MYSQL_HOME:-$HOME/.local/uc-mysql}"
PORT="${UC_MYSQL_PORT:-13306}"
MYSQLD=/usr/local/mysql/bin/mysqld
MYSQL=/usr/local/mysql/bin/mysql

case "${1:-status}" in
  init)
    mkdir -p "$DD"
    "$MYSQLD" --initialize-insecure --basedir=/usr/local/mysql --datadir="$DD/data"
    echo "已初始化：$DD/data"
    ;;
  start)
    "$MYSQLD" --basedir=/usr/local/mysql --datadir="$DD/data" \
      --socket="$DD/mysql.sock" --port="$PORT" \
      --pid-file="$DD/mysqld.pid" --log-error="$DD/error.log" \
      --mysqlx=0 --bind-address=127.0.0.1
    ;;
  accounts)
    "$MYSQL" -h 127.0.0.1 -P "$PORT" -u root --skip-password <<'SQL'
CREATE DATABASE IF NOT EXISTS user DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE IF NOT EXISTS chatte DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'uc_admin'@'%' IDENTIFIED WITH mysql_native_password BY 'admin-pwd';
CREATE USER IF NOT EXISTS 'dubhe_user_center'@'%' IDENTIFIED WITH mysql_native_password BY 'test-pwd';
GRANT ALL PRIVILEGES ON *.* TO 'uc_admin'@'%' WITH GRANT OPTION;
GRANT ALL PRIVILEGES ON `user`.* TO 'dubhe_user_center'@'%';
FLUSH PRIVILEGES;
SQL
    echo "账号就绪：uc_admin/admin-pwd（全权限）、dubhe_user_center/test-pwd（user.*）"
    ;;
  status)
    nc -z 127.0.0.1 "$PORT" && echo "MySQL :$PORT 运行中（数据目录 $DD）" || echo "MySQL :$PORT 未运行"
    ;;
  *)
    echo "用法: sh $0 {init|start|accounts|status}"; exit 1;;
esac
