#!/usr/bin/env bash
# 检查代码格式:Go 用 gofmt,web 用 Prettier(配置见 web/.prettierrc.json)。
#
# 用法:
#   scripts/check-format.sh            检查暂存区里新增/修改的文件(pre-commit 钩子调用)
#   scripts/check-format.sh --all      检查整个仓库
# 不通过时列出文件并以 1 退出。修复:gofmt -w . ;cd web && pnpm format
# 说明:检查的是工作区里这些文件的内容,部分暂存(git add -p)时以工作区为准。
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"

if [ "${1:-}" = "--all" ]; then
  mapfile -t files < <(git ls-files)
else
  mapfile -t files < <(git diff --cached --name-only --diff-filter=ACMR)
fi

go_files=() web_files=()
for f in "${files[@]}"; do
  [ -f "$f" ] || continue
  case "$f" in
    *.go) go_files+=("$f") ;;
    web/*) web_files+=("${f#web/}") ;;
  esac
done

status=0
if [ ${#go_files[@]} -gt 0 ]; then
  bad=$(gofmt -l "${go_files[@]}")
  if [ -n "$bad" ]; then
    echo "check-format: 以下 Go 文件未按 gofmt 格式化(修复:gofmt -w <文件>):" >&2
    printf '  %s\n' $bad >&2
    status=1
  fi
fi

if [ ${#web_files[@]} -gt 0 ]; then
  prettier="$root/web/node_modules/.bin/prettier"
  if [ ! -x "$prettier" ]; then
    echo "check-format: web 未安装依赖(cd web && pnpm install),跳过 Prettier 检查" >&2
  elif ! out=$(cd web && "$prettier" --list-different --ignore-unknown "${web_files[@]}"); then
    echo "check-format: 以下 web 文件未按 Prettier 格式化(修复:cd web && pnpm format):" >&2
    printf '  web/%s\n' $out >&2
    status=1
  fi
fi
exit $status
