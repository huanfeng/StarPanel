#!/usr/bin/env bash
# 一键部署：本机交叉编译 → 上传 → 重建容器 → 健康检查，失败自动回滚。
# 用法：scripts/deploy.sh [-t] [-n]   -t 先跑 go test  -n 只构建上传不重启（演练）
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f deploy/deploy.local.env ] && . deploy/deploy.local.env
: "${DEPLOY_HOST:?请在 deploy/deploy.local.env 中设置 DEPLOY_HOST（参考 deploy.local.env.example）}"
DEPLOY_DIR="${DEPLOY_DIR:-docker/easypanel}"
run_tests=0; dry=0
while getopts "tn" o; do case $o in t) run_tests=1;; n) dry=1;; *) exit 2;; esac; done

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
remote() { ssh -o ConnectTimeout=10 "$DEPLOY_HOST" "cd '$DEPLOY_DIR' && $*"; }

[ "$run_tests" = 1 ] && { say "go test ./..."; go test ./...; }

commit=$(git rev-parse --short HEAD)$(git diff --quiet HEAD -- || echo "+dirty")
out=$(mktemp -d)/easypanel
say "交叉编译 linux/amd64（$commit）"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$out" .
sum=$(sha256sum "$out" | cut -c1-12)

say "上传到 $DEPLOY_HOST:$DEPLOY_DIR/deploy"
remote "mkdir -p deploy/rootfs/data && chmod 0750 deploy/rootfs/data && [ -f deploy/ca-certificates.crt ] || cp /etc/ssl/certs/ca-certificates.crt deploy/"
scp -q deploy/Dockerfile.prebuilt "$DEPLOY_HOST:$DEPLOY_DIR/deploy/Dockerfile.prebuilt"
scp -q "$out" "$DEPLOY_HOST:$DEPLOY_DIR/deploy/easypanel.new"
[ "$dry" = 1 ] && { say "演练模式：已上传为 deploy/easypanel.new，未重启"; exit 0; }

say "切换二进制并重建容器"
remote "[ -f deploy/easypanel ] && cp -p deploy/easypanel deploy/easypanel.prev; mv deploy/easypanel.new deploy/easypanel && chmod 0755 deploy/easypanel && docker compose build -q && docker compose up -d"

healthy() {
  sleep 6
  remote 'id=$(docker compose ps -q easypanel); [ -n "$id" ] && [ "$(docker inspect -f "{{.State.Running}} {{.RestartCount}}" "$id")" = "true 0" ] && ! docker logs --tail 50 "$id" 2>&1 | grep -qiE "panic|fatal"'
}
if healthy; then
  say "部署成功：$commit（sha256 $sum）"
  remote 'docker compose logs --tail 8 easypanel 2>&1 | cut -c1-200'
else
  say "健康检查失败，回滚到上一版本"
  remote "[ -f deploy/easypanel.prev ] && cp -p deploy/easypanel.prev deploy/easypanel && docker compose build -q && docker compose up -d" || true
  remote 'docker compose logs --tail 30 easypanel 2>&1 | cut -c1-200' || true
  exit 1
fi
