#!/usr/bin/env bash
# 检查即将提交 / 推送的内容里有没有个人信息或密钥(仓库计划开源)。
#
# 用法:
#   scripts/check-private.sh --staged             暂存区新增的行(pre-commit 钩子调用)
#   scripts/check-private.sh --log <rev-list 参数>  这些提交新增的行与提交说明(pre-push 钩子调用),
#                                                 例如 --log origin/main..HEAD
#   scripts/check-private.sh --tree [版本]         某个版本(默认 HEAD)的全部文件
#
# 规则:
#   - 个人敏感词:<主仓库>/.local/private-patterns.txt(不提交;每行一个扩展正则,# 开头为注释),
#     放自己的域名、主机名、用户名、内网网段、本机路径等。清单本身就是个人信息,所以不能进仓库。
#   - 内置规则:私钥、常见云服务密钥与令牌。
# 命中时列出位置并以 1 退出;没有清单时提示但仍检查内置规则。
# 误报请调整清单里的正则,不要用 --no-verify 绕过。
set -euo pipefail

builtin_rules='-----BEGIN [A-Z ]*PRIVATE KEY-----
AKIA[0-9A-Z]{16}
gh[pousr]_[0-9A-Za-z]{36}
github_pat_[0-9A-Za-z_]{40,}
sk-[A-Za-z0-9_-]{32,}
xox[abposr]-[0-9A-Za-z-]{10,}
AIza[0-9A-Za-z_-]{35}'

common_dir=$(git rev-parse --git-common-dir)
main_root=$(cd "$common_dir/.." && pwd -P)
list=${STAR_PRIVATE_PATTERNS:-$main_root/.local/private-patterns.txt}

rules=$(mktemp)
trap 'rm -f "$rules"' EXIT
printf '%s\n' "$builtin_rules" > "$rules"
if [ -f "$list" ]; then
  grep -vE '^[[:space:]]*(#|$)' "$list" >> "$rules" || true
else
  echo "check-private: 没有个人敏感词清单 $list,只检查内置规则(私钥/令牌)。" >&2
fi

# 产出「位置<TAB>内容」,只取新增的行;提交说明逐行带上提交号。
added_from_diff() {
  awk '
    /^COMMIT / { c = $2; next }
    /^MSG\t/   { sub(/^MSG\t/, ""); print c " 提交说明\t" $0; next }
    /^\+\+\+ / { f = substr($0, 5); sub(/^b\//, "", f); next }
    /^@@/      { split($0, h, " "); split(h[3], n, ","); ln = substr(n[1], 2); next }
    /^\+/      { print (c ? c " " : "") f ":" ln "\t" substr($0, 2); ln++; next }
  '
}

case "${1:-}" in
  --staged)
    found=$(git diff --cached -U0 --no-color --no-ext-diff | added_from_diff | grep -E -f "$rules" || true)
    ;;
  --log)
    shift
    [ $# -gt 0 ] || { echo "用法: $0 --log <rev-list 参数>" >&2; exit 2; }
    found=$(git log -p -U0 --no-color --no-ext-diff --format='COMMIT %h%n%w(0,0,0)%B' "$@" |
      awk '/^COMMIT /{print; inmsg=1; next} /^diff --git /{inmsg=0} inmsg{print "MSG\t" $0; next} {print}' |
      added_from_diff | grep -E -f "$rules" || true)
    ;;
  --tree)
    rev=${2:-HEAD}
    found=$(git grep -nIE -f "$rules" "$rev" -- . || true)
    ;;
  *)
    sed -n '2,15p' "$0"; exit 2 ;;
esac

if [ -n "$found" ]; then
  echo "check-private: 发现疑似个人信息或密钥,已拦下(规则见 $list 与脚本内置规则):" >&2
  printf '%s\n' "$found" | cut -c1-200 | head -50 >&2
  echo "请改成通用示例值(如 example.com、192.168.1.x、/home/user),或把私有内容放进不提交的 .local/。" >&2
  exit 1
fi
