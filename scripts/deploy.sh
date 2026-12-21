#!/usr/bin/env bash
# 一键部署：本机构建前端与交叉编译 → 上传 → 重建容器 → 健康检查，失败自动回滚。
# 默认只部署到测试实例；加 -p 才更新正在使用的生产实例。
# 用法：scripts/deploy.sh [-p] [-t] [-n]
#   -p 部署到生产  -t 先跑 go test  -n 只构建上传不重启（演练）
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f .local/deploy.env ] && . .local/deploy.env
: "${DEPLOY_HOST:?请在 .local/deploy.env 中设置 DEPLOY_HOST（参考 scripts/deploy.env.example）}"
PROD_DIR="${DEPLOY_DIR:-docker/starpanel}"
TEST_DIR="${DEPLOY_TEST_DIR:-docker/starpanel-test}"
run_tests=0; dry=0; prod=0
while getopts "tnp" o; do case $o in t) run_tests=1;; n) dry=1;; p) prod=1;; *) exit 2;; esac; done
[ "$PROD_DIR" != "$TEST_DIR" ] || { echo "DEPLOY_TEST_DIR 不能和 DEPLOY_DIR 相同" >&2; exit 2; }
if [ "$prod" = 1 ]; then DEPLOY_DIR=$PROD_DIR; target="生产"; else DEPLOY_DIR=$TEST_DIR; target="测试"; fi

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
remote() { ssh -o ConnectTimeout=10 "$DEPLOY_HOST" "cd '$DEPLOY_DIR' && $*"; }

say "构建前端（web/）"
(cd web && pnpm install --frozen-lockfile --silent && pnpm build >/dev/null)
[ "$run_tests" = 1 ] && { say "go test ./... 与前端测试"; go test ./...; (cd web && pnpm test --silent); }

commit=$(git rev-parse --short HEAD)$(git diff --quiet HEAD -- || echo "+dirty")
out=$(mktemp -d)/starpanel
say "交叉编译 linux/amd64（$commit）"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$out" .
sum=$(sha256sum "$out" | cut -c1-12)

if [ "$prod" = 0 ] && ! ssh -o ConnectTimeout=10 "$DEPLOY_HOST" "[ -f '$TEST_DIR/compose.override.yaml' ]"; then
  : "${DEPLOY_TEST_LISTEN:?首次部署测试实例需要在 .local/deploy.env 中设置 DEPLOY_TEST_LISTEN（如 192.168.1.10:8790，端口不能与生产相同）}"
  say "初始化测试实例目录 $TEST_DIR（复制生产的 compose.yaml、.env、.secrets，数据卷独立、从空数据开始）"
  ssh -o ConnectTimeout=10 "$DEPLOY_HOST" "set -e; mkdir -p '$TEST_DIR' && cd '$TEST_DIR' && cp -p ~/'$PROD_DIR/compose.yaml' ~/'$PROD_DIR/.env' . && cp -rp ~/'$PROD_DIR/.secrets' . && cat > compose.override.yaml" <<YAML
# 测试实例：目录名决定 compose 项目名（容器与数据卷都带 starpanel-test 前缀），与生产互不影响。
services:
  starpanel:
    build:
      context: ./deploy
      dockerfile: Dockerfile.prebuilt
    command: [web, -rules-file, /data/rules.json, -listen, "$DEPLOY_TEST_LISTEN"]
YAML
fi

say "目标：$target实例（$DEPLOY_HOST:$DEPLOY_DIR）"
say "上传到 $DEPLOY_HOST:$DEPLOY_DIR/deploy"
remote "mkdir -p deploy/rootfs/data && chmod 0750 deploy/rootfs/data && [ -f deploy/ca-certificates.crt ] || cp /etc/ssl/certs/ca-certificates.crt deploy/"
scp -q deploy/Dockerfile.prebuilt "$DEPLOY_HOST:$DEPLOY_DIR/deploy/Dockerfile.prebuilt"
scp -q "$out" "$DEPLOY_HOST:$DEPLOY_DIR/deploy/starpanel.new"
[ "$dry" = 1 ] && { say "演练模式：已上传为 deploy/starpanel.new，未重启"; exit 0; }

say "切换二进制并重建容器"
remote "[ -f deploy/starpanel ] && cp -p deploy/starpanel deploy/starpanel.prev; mv deploy/starpanel.new deploy/starpanel && chmod 0755 deploy/starpanel && docker compose build -q && docker compose up -d"

healthy() {
  sleep 6
  remote 'id=$(docker compose ps -q starpanel); [ -n "$id" ] && [ "$(docker inspect -f "{{.State.Running}} {{.RestartCount}}" "$id")" = "true 0" ] && ! docker logs --tail 50 "$id" 2>&1 | grep -qiE "panic|fatal"'
}
if healthy; then
  say "部署成功（$target）：$commit（sha256 $sum）"
  remote 'docker compose logs --tail 8 starpanel 2>&1 | cut -c1-200'
else
  say "健康检查失败，回滚到上一版本"
  remote "[ -f deploy/starpanel.prev ] && cp -p deploy/starpanel.prev deploy/starpanel && docker compose build -q && docker compose up -d" || true
  remote 'docker compose logs --tail 30 starpanel 2>&1 | cut -c1-200' || true
  exit 1
fi
