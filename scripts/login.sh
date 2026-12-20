#!/usr/bin/env bash
# 测试时快速登录：显示账号，把密码放进剪贴板（不打印），并打开管理页面。
# 用法：scripts/login.sh [-p] [路径]     默认登录测试实例，-p 登录生产；例：scripts/login.sh traversal
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f deploy/deploy.local.env ] && . deploy/deploy.local.env
: "${DEPLOY_HOST:?请先配置 deploy/deploy.local.env}"
if [ "${1:-}" = "-p" ]; then shift; DEPLOY_DIR="${DEPLOY_DIR:-docker/starpanel}"
else DEPLOY_DIR="${DEPLOY_TEST_DIR:-docker/starpanel-test}"; fi

# 监听地址取自远端 compose.override.yaml 里的 -listen 参数
listen=$(ssh "$DEPLOY_HOST" "cd '$DEPLOY_DIR' && grep -o -- '-listen, *\"[^\"]*\"' compose.override.yaml | sed 's/.*\"\(.*\)\"/\1/'")
user=$(ssh "$DEPLOY_HOST" "cd '$DEPLOY_DIR' && sed -n 's/^STARPANEL_ADMIN_USER=//p' .env")
ssh "$DEPLOY_HOST" "cd '$DEPLOY_DIR' && tr -d '\r\n' < .secrets/admin_password" | { clip.exe 2>/dev/null || pbcopy 2>/dev/null || xclip -selection clipboard; }

url="https://${listen}/${1:-}"
echo "账号：$user"
echo "密码：已复制到剪贴板（直接粘贴即可；这是 .secrets 里的初始密码，若已在网页“账号设置”中修改，请用你设置的）"
echo "地址：$url（自签名证书，首次访问选“继续访问”；登录页勾选“保持登录”后一段时间内无需再输）"
start "" "$url" 2>/dev/null || open "$url" 2>/dev/null || xdg-open "$url" 2>/dev/null || true
