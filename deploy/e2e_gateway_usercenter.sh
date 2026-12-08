#!/bin/sh
# 端到端验收：网关 → user-center 协议链路（切换序第 3/7 步后可用）
#
# 覆盖：发现文档 / JWKS / 登录门户 / 授权码+PKCE 兑换 / 管理面 RS256 验签与身份注入。
# 用法（SPA 客户端为**公共客户端**：只凭 client_id + PKCE，无需密钥）：
#   GW=http://127.0.0.1:19080 UC=http://127.0.0.1:18090 \
#   MOBILE=13800008888 PASSWORD=admin \
#   sh deploy/e2e_gateway_usercenter.sh
#   # 机密客户端才需 CLIENT_SECRET（默认空＝公共客户端）
set -e
GW="${GW:-http://127.0.0.1:19080}"
UC="${UC:-http://127.0.0.1:18090}"
CLIENT_ID="${CLIENT_ID:-chatte}"
# 客户端密钥：公共客户端（chatte/station）留空；机密客户端按需提供
CLIENT_SECRET="${CLIENT_SECRET:-}"
MOBILE="${MOBILE:-13800008888}"
PASSWORD="${PASSWORD:-admin}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:5173/callback}"
# RFC 7636 的 S256 挑战（测试用固定 verifier）
VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
JAR=$(mktemp)
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  PASS $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL $1"; }
check() { # check <描述> <实际> <期望子串>
  if printf '%s' "$2" | grep -q -- "$3"; then ok "$1"; else bad "$1（实际：$(printf '%s' "$2" | head -c 160)）"; fi
}

echo "== 1. 网关直通发现文档（R28）=="
META=$(curl -s "$GW/.well-known/openid-configuration")
check "issuer 自描述" "$META" '"issuer"'
check "授权端点为 /oauth/authorize" "$META" '/oauth/authorize'
check "登出端点为 /oauth/logout" "$META" '/oauth/logout'

echo "== 2. 网关直通 JWKS（R28，RS256 公钥）=="
JWKS=$(curl -s "$GW/.well-known/jwks.json")
check "JWKS 含 RSA 公钥" "$JWKS" '"kty":"RSA"'
check "JWKS 含 kid" "$JWKS" '"kid"'
check "JWKS 算法为 RS256" "$JWKS" '"alg":"RS256"'

echo "== 3. 登录门户（R29，凭据只给用户中心）=="
# 门户提交成功 → 302 回跳（续签挂起的授权请求），失败 → 40105 业务体
LOGIN_CODE=$(curl -s -o /tmp/e2e_login_body.$$ -w '%{http_code}' -c "$JAR" -X POST "$GW/portal/login" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "mobile=$MOBILE" --data-urlencode "password=$PASSWORD")
BODY=$(cat /tmp/e2e_login_body.$$ 2>/dev/null || true); rm -f /tmp/e2e_login_body.$$
if [ "$LOGIN_CODE" = "302" ]; then ok "门户提交成功（302 回跳续签）"
elif printf '%s' "$BODY" | grep -q '"code":0'; then ok "门户提交成功（业务码 0）"
else bad "门户提交失败（HTTP $LOGIN_CODE / $BODY）"; fi
check "AS 会话 Cookie 已下发" "$(cat "$JAR")" 'SESSION'

echo "== 4. 授权码 + PKCE 兑换（R27）=="
LOC=$(curl -s -o /dev/null -D - -b "$JAR" -c "$JAR" \
  "$GW/oauth/authorize?response_type=code&client_id=$CLIENT_ID&redirect_uri=$(printf '%s' "$REDIRECT_URI" | sed 's|:|%3A|g;s|/|%2F|g')&scope=openid&code_challenge=$CHALLENGE&code_challenge_method=S256" \
  | tr -d '\r' | awk -F': ' '/^[Ll]ocation/{print $2}')
CODE=$(printf '%s' "$LOC" | sed -n 's/.*code=\([^&]*\).*/\1/p')
if [ -n "$CODE" ]; then ok "授权端点回跳带授权码"; else bad "授权端点未回跳授权码（Location=$LOC）"; fi

TOK=$(curl -s -X POST "$GW/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  --data-urlencode "code_verifier=$VERIFIER" \
  --data-urlencode "client_id=$CLIENT_ID" \
  ${CLIENT_SECRET:+--data-urlencode "client_secret=$CLIENT_SECRET"})
check "令牌兑换成功" "$TOK" '"access_token"'
check "含刷新令牌" "$TOK" '"refresh_token"'
AT=$(printf '%s' "$TOK" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

echo "== 5. 管理面经网关（R30：jwt-auth RS256 验签 + 身份头注入）=="
ADMIN=$(curl -s -H "Authorization: Bearer $AT" "$GW/admin/user/page")
check "管理面返回业务包装" "$ADMIN" '"code":0'
check "管理面返回数据" "$ADMIN" '"data"'

echo "== 6. 业务面经网关（R25，PHASE=add 阶段仍为 HS256 → 预期 401；PHASE=switch 后为 200）=="
QUOTA=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AT" "$GW/user/quota")
case "$QUOTA" in
  200) ok "业务面 RS256 验签通过（PHASE=switch 已切换）" ;;
  502|504) ok "业务面 RS256 验签通过（上游不可达：$QUOTA——本环境未起 YiBot，验签本身已过）" ;;
  401) bad "业务面验签未通过（401）：用户路由仍按 HS256 校验？" ;;
  *) bad "业务面状态码异常：$QUOTA" ;;
esac

rm -f "$JAR"
echo
echo "== 结果：PASS=$pass FAIL=$fail =="
[ "$fail" -eq 0 ]
