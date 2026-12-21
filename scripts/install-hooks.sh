#!/usr/bin/env bash
# 安装本仓库的 git 钩子(.git/hooks 不随仓库提交,新克隆后运行一次;所有 worktree 共用)。
#   pre-commit:检查暂存区新增内容有没有个人信息/密钥(scripts/check-private.sh --staged),
#              以及改动文件的代码格式(scripts/check-format.sh)
#   pre-push  :检查即将推送的提交(新增内容与提交说明)
set -euo pipefail
hooks="$(git rev-parse --git-common-dir)/hooks"
mkdir -p "$hooks"

# 钩子优先用当前工作区的检查脚本;老分支的 worktree 里没有它时,回退到主仓库的。
finder='script="$(git rev-parse --show-toplevel)/scripts/check-private.sh"
[ -x "$script" ] || script="$(cd "$(git rev-parse --git-common-dir)/.." && pwd -P)/scripts/check-private.sh"
[ -x "$script" ] || { echo "找不到 scripts/check-private.sh,跳过个人信息检查" >&2; exit 0; }'

cat > "$hooks/pre-commit" <<HOOK
#!/usr/bin/env bash
# 由 scripts/install-hooks.sh 安装
$finder
"\$script" --staged || exit 1
fmt="\$(dirname "\$script")/check-format.sh"
[ -x "\$fmt" ] && exec "\$fmt"
exit 0
HOOK

cat > "$hooks/pre-push" <<HOOK
#!/usr/bin/env bash
# 由 scripts/install-hooks.sh 安装:检查将要推送、远端还没有的提交
$finder
remote="\$1"
zero=0000000000000000000000000000000000000000
status=0
while read -r lref lsha rref rsha; do
  [ "\$lsha" = "\$zero" ] && continue                      # 删除远端分支
  if [ "\$rsha" = "\$zero" ] || ! git cat-file -e "\$rsha^{commit}" 2>/dev/null; then
    # 新分支,或远端提交本地没有(如改写历史后的强制推送):检查远端分支里还没有的提交
    "\$script" --log "\$lsha" --not --remotes="\$remote" || status=1
  else
    "\$script" --log "\$rsha..\$lsha" || status=1
  fi
done
exit \$status
HOOK

chmod +x "$hooks/pre-commit" "$hooks/pre-push"
echo "已安装 pre-commit、pre-push 钩子到 $hooks"
