#!/usr/bin/env bash
# StarPanel 一键安装 / 升级（Linux + Docker）。
#   curl -fsSL https://raw.githubusercontent.com/huanfeng/StarPanel/main/scripts/install.sh | bash
# 可用环境变量覆盖默认值（放在 bash 前，如 `curl … | STARPANEL_DIR=/srv/starpanel bash`）：
#   STARPANEL_DIR         安装目录，默认 /opt/starpanel
#   STARPANEL_LISTEN      管理界面监听地址，默认「本机内网 IP:8789」；须是具体 IP，非 127.0.0.1 时使用自签名 HTTPS
#   STARPANEL_ADMIN_USER  初始管理员账号，默认 admin
#   STARPANEL_VERSION     镜像版本，默认 latest
#   STARPANEL_NET         设为 1 启用 starpanel-net 容器，让 EasyTier 可以创建虚拟网卡；设为 0 停用
#   STARPANEL_REF         下载 compose.yaml 所用的 Git 分支或标签，默认 main
# 重复执行即升级：更新 compose.yaml 与镜像，保留已有的 .env、初始密码和数据卷。
set -euo pipefail

DIR=${STARPANEL_DIR:-/opt/starpanel}
REF=${STARPANEL_REF:-main}
RAW=https://raw.githubusercontent.com/huanfeng/StarPanel/$REF

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m错误：%s\033[0m\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "仅支持 Linux（StarPanel 使用 host 网络）。"
case "$(uname -m)" in x86_64 | amd64 | aarch64 | arm64) ;; *) die "不支持的架构 $(uname -m)，镜像仅提供 amd64 与 arm64。" ;; esac
command -v docker >/dev/null || die "未找到 docker，请先安装 Docker Engine：https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || die "未找到 docker compose（v2 插件），请先安装：https://docs.docker.com/compose/install/linux/"
command -v curl >/dev/null || die "未找到 curl。"

SUDO=
if [ "$(id -u)" != 0 ]; then
  if docker info >/dev/null 2>&1 && mkdir -p "$DIR" 2>/dev/null && [ -w "$DIR" ]; then
    :
  elif command -v sudo >/dev/null; then
    SUDO=sudo
  else
    die "当前用户无权使用 docker 或写入 $DIR，请用 root 运行，或设置 STARPANEL_DIR 为可写目录。"
  fi
fi
run() { $SUDO "$@"; }

# 管理界面不允许监听 0.0.0.0，默认取默认路由所在网卡的 IPv4 地址。
detect_ip() {
  local ip
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
  [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  printf '%s' "${ip:-127.0.0.1}"
}

say "安装目录：$DIR"
run mkdir -p "$DIR/.secrets"
run chmod 0700 "$DIR/.secrets"
cd "$DIR"

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
say "下载 compose.yaml（$REF）"
curl -fsSL "$RAW/compose.yaml" -o "$tmp" || die "下载 $RAW/compose.yaml 失败。"
if [ -f compose.yaml ] && ! cmp -s "$tmp" compose.yaml; then
  run cp -p compose.yaml compose.yaml.bak
  say "旧的 compose.yaml 已备份为 compose.yaml.bak"
fi
run install -m 0644 "$tmp" compose.yaml

if [ -f .env ]; then
  say "保留已有的 .env"
else
  listen=${STARPANEL_LISTEN:-$(detect_ip):8789}
  printf 'STARPANEL_LISTEN=%s\nSTARPANEL_ADMIN_USER=%s\nSTARPANEL_VERSION=%s\n' \
    "$listen" "${STARPANEL_ADMIN_USER:-admin}" "${STARPANEL_VERSION:-latest}" | run tee .env >/dev/null
  run chmod 0600 .env
fi

case "${STARPANEL_NET:-}" in
  1)
    [ -c /dev/net/tun ] || die "宿主机没有 /dev/net/tun，无法创建虚拟网卡。可先执行 modprobe tun；宿主机是 LXC 时，需在外层 Proxmox 中为它添加该设备。"
    run sed -i '/^COMPOSE_PROFILES=/d' .env
    echo 'COMPOSE_PROFILES=net' | run tee -a .env >/dev/null
    say "已启用虚拟网卡容器 starpanel-net"
    ;;
  0)
    run docker compose --profile net rm -sf starpanel-net
    run sed -i '/^COMPOSE_PROFILES=/d' .env
    say "已停用虚拟网卡容器 starpanel-net"
    ;;
esac

new_password=
if [ -s .secrets/admin_password ]; then
  say "保留已有的初始密码 .secrets/admin_password"
else
  new_password=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16 || true)
  printf '%s' "$new_password" | run tee .secrets/admin_password >/dev/null
  # 容器内以非 root 用户读取，文件需可读；父目录 0700 限制宿主机上的其他用户。
  run chmod 0444 .secrets/admin_password
fi

say "拉取镜像并启动"
run docker compose pull
run docker compose up -d --remove-orphans

listen=$(run sed -n 's/^STARPANEL_LISTEN=//p' .env | tail -n1)
listen=${listen:-127.0.0.1:8789}
case "$listen" in 127.* | localhost:*) url="http://$listen/" ;; *) url="https://$listen/" ;; esac
user=$(run sed -n 's/^STARPANEL_ADMIN_USER=//p' .env | tail -n1)

printf '\n\033[1;32mStarPanel 已启动。\033[0m\n'
printf '  管理地址：%s\n' "$url"
case "$url" in https://*) printf '  （使用自签名证书，浏览器提示不受信任时，核对 `docker compose logs` 里的证书指纹后继续访问）\n' ;; esac
if [ -n "$new_password" ]; then
  printf '  初始账号：%s\n  初始密码：%s\n' "${user:-admin}" "$new_password"
  printf '  登录后请在「设置 › 账号」修改；初始密码保存在 %s/.secrets/admin_password。\n' "$DIR"
else
  printf '  账号密码沿用之前的设置。\n'
fi
printf '  管理命令：cd %s && docker compose logs -f | restart | down\n' "$DIR"
