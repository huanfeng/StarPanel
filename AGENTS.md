# AGENTS.md — StarPanel 项目约定（面向 AI agent）

本文件记录本项目里 agent 必须遵守的约定，与 Star 系列其它项目（StarBox 等）保持一致。个人/全局规则（如提交纪律）在各自的 CLAUDE.md 中，这里只写与本仓库相关的。

## 前端（web/）

- 界面基于共享 UI 库 `@star/ui`（starui，独立仓库，源码形态引用）；通用组件、样式令牌改动应提交到 starui，不在本仓库复制修改。
- 包管理器用 **pnpm**；测试 `pnpm test`，类型检查 `pnpm tsc -b`，构建 `pnpm build`。界面文案用中文。
- **禁止使用浏览器自带的对话框**：不得使用 `window.confirm` / `alert` / `prompt`（含不带 `window.` 的写法），一律用 `@star/ui` 的应用内对话框（`useConfirm` / `Dialog`）。有测试扫描源码。
- **悬停提示统一用 `@star/ui` 的 Tooltip，不得使用原生 `title` 属性**：按钮用 `<Button tooltip="…">`；其他元素用 `<Tooltip content="…">`；会被截断的文字用 `<TruncateText>`。图标按钮仍需 `aria-label`。
- 有未保存修改的对话框：点击对话框外部或按 Esc 不得直接关闭；用户明确点「X」或「取消」时先用应用内确认框询问是否放弃修改。
- 改动页面布局后检查手机宽度（360/390/430）下无整页横向溢出。

## 代码格式

- Go 用 `gofmt`，web 用 Prettier（配置 `web/.prettierrc.json`：单引号、无分号、行宽 160）；其他文件遵循根目录 `.editorconfig`，换行统一 LF（`.gitattributes`）。
- 改完代码先格式化再提交：`gofmt -w .`，`cd web && pnpm format`。pre-commit 钩子（`scripts/check-format.sh`）会拦下未格式化的文件；全仓检查用 `scripts/check-format.sh --all`。
- 不要另引入其他格式化工具或改格式配置；只调整格式的大改动单独提交。

## 部署

- 生产实例正在实际使用，**不得随意重启**。`scripts/deploy.sh` 默认只部署到独立的测试实例；`scripts/deploy.sh -p` 更新生产，**必须先经用户确认**。
- 测试实例与生产都用 host 网络：测试实例里的穿透规则端口不能与生产重复，也不要配置会修改真实 DNS 的 DDNS 任务或 Webhook。
- 服务器上的数据卷保存全部规则、证书、账号；操作卷之前先备份，往容器里管道写文件必须用 `docker exec -i`。
- 版本号：根目录 `VERSION` 是唯一来源（不带 `v`）。发版前先改它再打同号的 `v*` 标签，工作流会核对；其他构建显示为「版本号-dev+提交号」。界面在登录页和侧栏底部显示版本。
- 公开发布：推送 `v*` 标签（如 `v1.0.0`）由 GitHub Actions（`.github/workflows/release.yml`）构建 amd64 + arm64 镜像并推到 `ghcr.io/huanfeng/starpanel`；打标签前须经用户确认。
- 面向其他用户的部署入口是根目录 `compose.yaml`（使用公开镜像）和 `scripts/install.sh`（一键安装 / 升级），两者的变量与行为改动要同步，并同步 README「快速开始」。
- 镜像在本机交叉编译后上传，不在服务器上构建。部署配置在不提交的 `.local/deploy.env`（模板 `scripts/deploy.env.example`）。

## 个人信息（必须遵守）

- **任何提交的内容都不得包含个人信息**：真实域名/主机名、服务器 IP（含内网 IP 与端口）、用户名与账号密码、令牌、本机路径、外部私有项目名。代码、测试、文档、提交说明一律适用。
- 需要举例时用通用值：`example.com`、`192.168.1.x`、`/home/user`、`user@lan-server`。
- 私有内容（部署配置、敏感词清单、备份）放在不提交的 `.local/` 目录。
- 每次提交、推送前自动检查：用 `scripts/install-hooks.sh` 装好 pre-commit / pre-push 钩子（新克隆后运行一次）；手动检查 `scripts/check-private.sh --staged`、`scripts/check-private.sh --log origin/main..HEAD`。被拦下时改内容，**不得用 `--no-verify` 绕过**。
- 敏感词清单在不提交的 `.local/private-patterns.txt`；发现新的个人信息类型时把它加进清单。
