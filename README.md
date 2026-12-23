# StarPanel · 家庭网络面板

StarPanel 是独立运行的 Go 家庭网络面板，支持 STUN 穿透、TCP／UDP 转发、公网连通性验证，以及通过 Webhook 发布公网 IP 和端口。与 CC Remote 可通过令牌保护的 API 配合使用。STUN、协调服务和公网探针处理探测或信令，穿透规则接到的业务连接由宿主转发。

## 快速开始（Linux + Docker）

需要 Linux 宿主机（x86_64 或 arm64）以及 Docker Engine 和 Docker Compose v2。镜像发布在 `ghcr.io/huanfeng/starpanel`，同时提供 amd64 与 arm64。

### 一键安装

```sh
curl -fsSL https://raw.githubusercontent.com/huanfeng/StarPanel/main/scripts/install.sh | bash
```

脚本会在 `/opt/starpanel` 下载 `compose.yaml`，生成 `.env` 与 16 位随机初始密码（`.secrets/admin_password`），拉取镜像并启动，最后打印管理地址和初始账号密码。管理界面默认监听本机内网 IP 的 `8789` 端口，并自动使用自签名证书启用 HTTPS（见下文 [HTTPS 管理入口](#https-管理入口)）。

可在 `bash` 前设置环境变量覆盖默认值：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `STARPANEL_DIR` | `/opt/starpanel` | 安装目录 |
| `STARPANEL_LISTEN` | 本机内网 IP:8789 | 管理界面监听地址，必须是具体 IP；`127.0.0.1:8789` 只允许本机访问 |
| `STARPANEL_ADMIN_USER` | `admin` | 初始管理员账号 |
| `STARPANEL_VERSION` | `latest` | 镜像版本，如 `1.0.0` |

例如 `curl -fsSL …/install.sh | STARPANEL_LISTEN=127.0.0.1:8789 bash`。**升级**时重新运行同一条命令即可：脚本会更新 `compose.yaml` 并拉取新镜像，已有的 `.env`、初始密码和数据都会保留。

### 使用 compose 模板手动部署

```sh
mkdir -p starpanel/.secrets && cd starpanel
curl -fsSLO https://raw.githubusercontent.com/huanfeng/StarPanel/main/compose.yaml
chmod 0700 .secrets
LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16 > .secrets/admin_password   # 初始密码
chmod 0444 .secrets/admin_password
echo 'STARPANEL_LISTEN=192.168.1.10:8789' > .env   # 换成宿主机的局域网 IP；不设置则只监听 127.0.0.1:8789
docker compose up -d
```

`compose.yaml` 开头列出了 `.env` 可用的变量。升级：`docker compose pull && docker compose up -d`。

### 账号与数据

环境变量和密码文件提供的是**初始**账号和密码（密码至少 6 个字符）。登录后可在左侧「设置 › 账号」中直接修改账号和密码，立即生效、无需重启；修改结果以加盐哈希保存在规则文件旁的 `rules.json.admin.json`，此后优先于初始账号。忘记密码时删除该文件并重启，即恢复为初始账号和密码（Docker 部署：`docker run --rm -v starpanel_starpanel_data:/data busybox rm /data/rules.json.admin.json` 后 `docker compose restart`，卷名前缀与安装目录名一致）。协调服务和验证探针沿用 `NAT_TRAVERSE_KEY` 等已有配置。

部署使用 `network_mode: host`，让容器直接使用宿主机的网卡和动态端口，请在宿主机防火墙开放规则所用的 TCP 或 UDP 端口。容器以非 root 用户运行，根文件系统只读，并去掉了全部 Linux capabilities，默认不具备自动修改宿主机防火墙的权限。数据保存在 `starpanel_data` 卷的 `/data` 下，备份时保留整个卷即可（规则、STUN 设置、账号、证书和规则日志）。 [Docker 主机网络](https://docs.docker.com/engine/network/drivers/host/) · [Compose Secrets](https://docs.docker.com/compose/how-tos/use-secrets/)

管理界面只监听回环地址时，可在自己的电脑上运行 `ssh -N -L 127.0.0.1:8789:127.0.0.1:8789 user@linux-host`，然后打开本机的 [StarPanel](http://127.0.0.1:8789/)。

在 Linux 使用 Docker bridge 会多一层容器网络转换，并且需要显式管理入站端口；Docker Desktop（Windows、macOS）的主机网络也无法绑定到宿主机的指定网卡地址。在这些系统上需要完整的宿主网卡、监听和映射能力时，请从源码构建并原生运行。 [Docker Desktop 主机网络限制](https://docs.docker.com/engine/network/drivers/host/#limitations)

## 从源码构建

需要 Go 1.26 或更新版本，以及 Node.js 与 pnpm（构建管理界面）。

```sh
(cd web && pnpm install && pnpm build)   # 管理界面构建到 web/dist，随后嵌入二进制
go build -trimpath -o starpanel .
STARPANEL_ADMIN_USER=admin STARPANEL_ADMIN_PASSWORD='至少 6 个字符的密码' ./starpanel web
```

然后打开 [StarPanel](http://127.0.0.1:8789/) 登录。长期运行时，可设置 `STARPANEL_ADMIN_PASSWORD_FILE` 指向受系统权限保护的密码文件，代替 `STARPANEL_ADMIN_PASSWORD`。Windows 上把 `go build` 的输出改为 `starpanel.exe`，并用 PowerShell 的 `$env:STARPANEL_ADMIN_USER = 'admin'` 设置环境变量。

自行构建镜像：先构建 `web/dist`，再 `docker build --build-arg VERSION=dev -t ghcr.io/huanfeng/starpanel:dev .`，并在 `.env` 中设置 `STARPANEL_VERSION=dev`。

### HTTPS 管理入口

管理监听使用具体 IP，默认只监听回环地址 `127.0.0.1:8789`。

**在局域网内直接使用**：把 `-listen` 改为宿主的局域网 IP，例如 `-listen 192.168.1.10:8789`。未提供证书时，StarPanel 会自动生成自签名证书并启用 HTTPS，无需自备证书。证书和私钥保存在 `<规则文件>.tls/`（Docker 中是 `/data/rules.json.tls/`），重启后复用；监听地址变化或临近到期（5 年有效期）时自动重新生成。首次访问浏览器会提示证书不受信任，核对启动日志（`docker compose logs`）中打印的 SHA-256 指纹后选择继续访问即可。Docker 部署时在 `.env` 中设置 `STARPANEL_LISTEN=192.168.1.10:8789`（一键安装已自动设置）。宿主机 IP 变化后需同步修改，否则容器无法启动。

HTTPS 直连时，管理端口可在「设置 › 访问端口」修改，立即生效；网页中保存的端口优先于 `-listen` 中的端口（保存在 `<规则文件>.web.json`，删除该文件并重启即恢复）。Docker 部署仅在 host 网络下修改直接有效，其他网络模式还要改端口映射。

不提供明文 HTTP 界面：管理密码和会话不应在网络上明文传输。用 `http://` 访问管理端口时只会跳到 `https://`，不需要另开端口。需要受浏览器信任的证书时，配置 `-tls-cert` 和 `-tls-key`。使用自有域名时，证书须覆盖该域名，并用 `-public-url` 指定浏览器实际访问的 HTTPS 地址，例如 `https://panel.example.net:8789`。

若由同一台宿主机的反向代理提供 HTTPS，保留 StarPanel 默认的回环监听，启动时设置 `-public-url https://panel.example.net`，反向代理转发到 `http://127.0.0.1:8789` 并保留原始 `Host`。管理入口适合放在局域网或 VPN 内，从公网使用的 CC Remote 业务端口可以单独验证。Docker 中可在本地 `compose.override.yaml` 覆盖命令，例如：

```yaml
services:
  starpanel:
    command: [web, -rules-file, /data/rules.json, -public-url, https://panel.example.net]
```

## 功能开关

穿透规则、DDNS、Web 反代、ACME 自动证书和 EasyTier 组网各有独立开关，可在各自页面顶栏右侧或左侧「设置 › 功能开关」中切换，立即生效且无需重启。**关闭的功能不会创建任何后台任务**：没有协程、监听端口或定时器，已有配置仍保留，重新打开后恢复。穿透规则默认开启以保持原有行为，其余默认关闭。开关状态保存在 `rules.json.features.json`。

## 端口转发与 IPv6

端口转发规则可选 IP 版本：**IPv4**（默认）、**IPv6**、**IPv4 + IPv6**。IPv6 规则填 `[IPv6]:端口`，只填端口则监听本机所有 IPv6 地址；双栈规则只需填端口，同一个端口同时接收 IPv4 和 IPv6。转发目标不受监听协议族限制，可以把 IPv6 入站转给只有 IPv4 的内网服务。STUN 穿透、NAT-PMP 和 Linux 防火墙自动放行目前只支持 IPv4，IPv6 端口需在 ip6tables 中手动放行。

## DDNS

打开「DDNS」功能后，先在 [DDNS](http://127.0.0.1:8789/ddns) 页的「DNS 账号」标签添加服务商账号（目前支持 Cloudflare），再在「任务列表」创建任务。每个任务包含域名列表、IP 版本（IPv4、IPv6 或两者）、IP 来源和服务商，Cloudflare 任务选择一个账号即可，Token 只保存在账号里。账号可点「验证」查看 Token 能管理的域名；修改 Token 后，使用该账号的任务自动重启；被任务使用的账号不能删除。

| IP 来源 | 说明 |
| --- | --- |
| 本机网卡 | 读取指定网卡的 IPv4／IPv6 地址，适合有公网 IP 的宽带。私网、CGNAT、链路本地地址会被过滤。网卡有多个公网地址时可选：**智能选择**（默认，优先长期稳定地址，避开 IPv6 临时地址和已弃用地址，多个时按固定顺序取第一个）、**按序号**、**按前缀/后缀匹配**（网段如 `2001:db8::/32`，或 IPv6 接口 ID 如 `::1234`，前缀变化后仍能选中同一台设备）。编辑任务时会列出候选地址并标出将采用的一个。 |
| 外部 HTTP 查询 | 按顺序请求 IP 查询服务，第一个返回合法公网地址的即采用，不比较各家结果。留空使用内置列表：IPv4 为 `ipv4.ddnspod.com`、`ip.3322.net`、`4.ipw.cn`，IPv6 为 `ipv6.ddnspod.com`。某个地址失败时记一条警告日志（持续失败只记一次，恢复时再记一次）。 |
| STUN 规则 | 使用某条穿透规则已通过公网验证的映射地址，仅支持 IPv4。 |

| 服务商 | 说明 |
| --- | --- |
| Cloudflare | 使用所选账号的 API Token（需 Zone DNS 编辑权限），自动匹配 Zone，记录不存在时创建，内容、TTL、代理状态无变化则跳过。 |
| Webhook | 复用 Webhook 请求模板，额外支持 `#{domain}` 和 `#{ip_version}`。每个域名、每种 IP 版本各发送一次。IP 来源为 STUN 规则时还可用 `#{port}`、`#{address}`，端口变化也会重新发送。 |
| SRV 记录 | Cloudflare 任务的 IP 来源为 STUN 规则时，可填写 SRV 记录名（如 `_minecraft._tcp.mc.example.com`）。记录目标为第一个域名、端口为 STUN 映射端口，端口变化时自动更新。未配公网探针的规则获得映射即采用；配了探针的规则须验证通过。 |

仅在 IP 变化时才调用服务商，失败按指数退避重试。同一域名不能出现在两个启用的 Cloudflare 任务中。账号与任务保存在 `rules.json.ddns.json`（权限 0600）；旧版把 Token 存在每个任务里，升级后自动提取为账号，相同 Token 只建一个。

## EasyTier 组网

在「EasyTier 组网」页打开功能开关后，可以管理多份 [EasyTier](https://github.com/EasyTier/EasyTier) 配置，把不同地点的设备连成一个虚拟网络。

- **新建**：先选用途。「创建新网络」自动生成密钥，「加入已有网络」只需网络名、密钥和一个入口地址，「导入配置」粘贴或上传现有的 TOML。
- **添加设备**：在已有配置上点「添加设备」，填写设备名和类型（电脑或手机、服务器、另一处内网），即可得到带好密钥、入口和空闲虚拟 IP 的配置，可在客户端中照着填写，或下载 TOML、`compose.yaml`。已分配的虚拟 IP 会记录下来，设备离线时也不会重复分配。移除记录不会让设备失效，要阻止它加入须更换所有节点的密钥。
- **编辑**：表单覆盖常用选项和 WireGuard 接入、SOCKS5、手动路由、出口节点、MTU 等高级选项；ACL、安全模式等其余字段在「源码」中编辑，用表单保存时会原样保留（注释除外）。保存时会检查格式，并提示不会生效的字段。每份配置保留最近 10 个历史版本。
- **导出**：可导出 TOML 或内嵌配置的 `compose.yaml`，默认隐藏网络密钥。只管理和导出配置时不需要安装程序。
- **在本机运行**：先在「程序」标签安装官方程序，可以选择[下载代理](#下载代理)、填写镜像或上传安装包，安装前核对 SHA-256。异常退出会自动重启，StarPanel 重启后自动恢复。管理端口固定只监听本机。

默认的 Docker 部署没有创建虚拟网卡的权限，只能以「免虚拟网卡」方式运行：其他节点可以访问本机和共享网段，本机访问对方需要配置端口转发。

### 虚拟网卡

本机要直接访问虚拟网络，或让两地内网互通，需要启用独立的 `starpanel-net` 容器：

```bash
curl -fsSL https://raw.githubusercontent.com/huanfeng/StarPanel/main/scripts/install.sh | STARPANEL_NET=1 bash
```

手动部署时，在 `.env` 中加入 `COMPOSE_PROFILES=net`，再执行 `docker compose up -d`。宿主机须有 `/dev/net/tun`；宿主机是 Proxmox 的 LXC 时，在 CT 的「资源 › 添加 › 设备直通」中填写该路径。

- `starpanel-net` 以 root 运行，但只有 `NET_ADMIN` 和 `NET_RAW` 权限。它只运行哈希匹配的官方程序，不开放端口，也读不到 StarPanel 的数据。管理界面仍以非 root、无额外权限的方式运行。
- 只重启管理界面时组网不会中断。更新镜像会重建两个容器，组网会短暂断开并自动恢复。关闭 EasyTier 功能会停止组网。
- **让内网其他设备也能访问对方网段**：在路由器上添加静态路由，目标为对方网段，下一跳为本机。Docker 默认禁止转发，还需在宿主机上放行（`eth0` 换成实际的内网网卡，并在配置源码的 `[flags]` 中固定 `dev_name = "tun0"`）：

```bash
iptables -I DOCKER-USER -i tun0 -o eth0 -j ACCEPT
iptables -I DOCKER-USER -i eth0 -o tun0 -j ACCEPT
```

这两条规则在宿主机重启后会丢失，需要加入开机脚本。共享网段不要与对方的内网网段重复，否则路由会冲突。

配置（含网络密钥）保存在规则文件旁的 `rules.json.easytier.json`，权限为 0600；程序和运行文件在 `rules.json.easytier/`。

## 下载代理

所在网络无法直接访问 GitHub 时，在「设置 › 下载代理」添加代理（HTTP、HTTPS 或 SOCKS5，可带账号密码），再到需要下载的地方选用。可以添加多个，保存前可测试能否访问 GitHub。目前用于两处：

- 「EasyTier 组网 › 程序」下载官方程序。
- 「STUN 穿透 › STUN 服务器」从在线列表导入。

不选代理时直接连接；如果设置了 `HTTPS_PROXY` 等环境变量，则使用环境变量中的代理。选用的代理被删除后，下载会报错并要求重新选择，不会改为直连。代理只用于下载，不影响穿透、反代、组网、DDNS 和证书申请。设置（含密码）保存在规则文件旁的 `rules.json.outbound.json`，权限为 0600。

## Web 反代

打开「Web 反代」功能后，在 [Web 反代](http://127.0.0.1:8789/proxy) 页配置监听地址和站点。HTTP、HTTPS 监听地址留空表示不监听该协议，IPv6 监听（`[::]` 同端口）为可选项。**监听 80／443 需要宿主允许绑定这些端口，且不能被其他服务占用。**

- **路由**：按 Host（精确域名优先于单层通配 `*.example.com`）和路径前缀（最长优先）转发到 `http://` 或 `https://` 上游，支持 WebSocket 与流式响应，可去除前缀、保留原始 Host、改写请求和响应头。
- **访问控制**：IP／CIDR 白名单和黑名单（黑名单优先，只匹配直连的客户端地址）；可选 Basic Auth，密码以 PBKDF2 加盐哈希保存，不会回显。连续认证失败的来源会被临时锁定。
- **证书**：站点可指定证书和私钥文件，按 SNI 选择并在文件更新后自动重载；留空时使用 ACME 签发的证书或默认证书。
- **防护**：拒绝指向自身监听端口的上游，拒绝含 `.`／`..` 的路径。

> 反代只能看到直连的客户端地址。如果前面还有 CDN 或其他代理，所有请求会共用一个来源地址，访问控制和失败锁定会一并生效。

## ACME 自动证书

打开「ACME 自动证书」功能后，在左侧「Web 服务 › 证书」页配置。先用「测试环境（staging）」验证流程，再切换到正式环境，避免触发 Let's Encrypt 的速率限制。

| 验证方式 | 要求 |
| --- | --- |
| HTTP-01 | 域名解析到本机，公网能访问本机 80 端口，且反代的 HTTP 监听已开启。StarPanel 在 HTTP 监听上应答挑战，不会让 lego 另外监听。不支持通配符。 |
| DNS-01（Cloudflare） | 需要 Cloudflare API Token，不需要开放 80 端口，支持通配符域名。 |

证书在到期前约 30 天（可配置）自动续期，签发串行执行，失败按指数退避并至少间隔 10 分钟再试。证书和账号密钥保存在 `rules.json.acme/`，配置在 `rules.json.acme.json`。

### 迁移已有规则

停止旧进程并备份 `rules.json`、同目录的 `rules.json.stun.json` 和 `rules.json.logs/`。可以将它们复制到新的状态目录，或用 `-rules-file` 指向旧 `nat-traverse/rules.json`。迁移到容器时，确认证书文件已只读挂载，并将规则中的路径改为容器内路径。不同进程使用独立的规则文件，避免同时占用同一监听端口。

## 与 CC Remote 配合

StarPanel 管理转发规则，CC Remote 后端可以用一枚独立令牌读取指定规则的公网入口。在 StarPanel 设置 `STARPANEL_API_RULE_ID`，以及 `STARPANEL_API_TOKEN` 或 `STARPANEL_API_TOKEN_FILE`。选用至少 32 字符的随机令牌，规则 ID 可从规则详情获取。配置只允许读取这一条规则，返回映射和状态，不返回目标服务地址、账号密码或 Webhook 配置。

```http
GET /api/v1/rules/{id}/endpoint HTTP/1.1
Authorization: Bearer <token>
```

返回 `rule_id`、`protocol`、`enabled`、`state` 和 `public_verified`。完成检测后还会返回 `checked_at`。`endpoint` 是观察到的公网 `IP:端口`，规则停用或当前没有可公开路由的映射时省略该字段。`public_verified` 表示该映射已通过外部探针。展示公网访问入口时，应依据规则启用状态和验证结果判断可用性。跨主机请求通过可信 HTTPS 发送令牌。令牌存放在服务端，轮换时替换令牌并重启 StarPanel，再更新客户端配置。

对于 Compose，先创建 `.secrets/api_token`（可用 `openssl rand -hex 32` 生成，文件权限同管理员密码），再把以下配置合并到本地 `compose.override.yaml`，并在启动前设置 `STARPANEL_API_RULE_ID`：

```yaml
services:
  starpanel:
    environment:
      STARPANEL_API_RULE_ID: ${STARPANEL_API_RULE_ID:?Set STARPANEL_API_RULE_ID}
      STARPANEL_API_TOKEN_FILE: /run/secrets/api_token
    secrets:
      - api_token
secrets:
  api_token:
    file: ./.secrets/api_token
```

后续接入原生 DDNS 时，可以复用同一套公网验证和规则日志。当前版本通过 Webhook 调用已有的 DNS 或跳转服务。DNS 的 A/AAAA 记录保存地址，浏览器使用的动态端口仍由独立的 HTTPS 跳转或反向代理处理。

## Web 规则管理

登录后默认进入概览页，左侧菜单进入各功能页。最多可配置 64 条规则，每条可独立新增、编辑、启停、删除或立即检测。在列表中可直接切换规则的启用状态。规则保存到系统用户配置目录的 `starpanel/rules.json`，也可用 `-rules-file` 指定文件。

| 配置 | 用法 |
| --- | --- |
| STUN 穿透 | 每条选择 IPv4 TCP 或 UDP，目标填应用的 `host:port`。编辑框分「简易」和「高级」：简易只需名称、协议、目标和 Webhook；已用到高级选项的规则会直接以高级模式打开。高级里可单独指定 STUN 服务器，留空继承对应协议的全局列表。 |
| UPnP | STUN 规则可勾选「UPnP 自动映射」：通过 SSDP 发现路由器，请求把同号外部端口映射到监听端口，每 60 秒续约，停用规则时删除；路由器只支持永久映射时自动改用永久映射。每次映射后用 GetSpecificPortMappingEntry 回读确认路由器确实记下了这条映射（路由器不支持回读时注明「未能确认」，映射丢失或指向别处则按失败重试），并读取路由器外网地址：它是内网地址时标注「双层 NAT」，此时 UPnP 只打通路由器这一层，外层要靠上游设备（光猫等）的映射。可指定 UPnP 网关，留空自动发现。Docker 部署需 host 网络才能收到 SSDP 响应。 |
| 本地转发 | 直接监听 TCP 或 UDP 并转发到目标。可独立使用，或配合路由器已有的端口映射。 |
| 网卡与监听 | 一般不用填写：本地 IP 留空时自动使用默认出口网卡的 IPv4，本地端口留空时由系统分配，实际地址显示在列表中。也可指定网卡（跟随该网卡的 IPv4）或具体 IPv4。网卡缺失后规则会等待恢复。「仅建立映射」需要固定端口。 |
| NAT-PMP 与防火墙 | 可填写支持 NAT-PMP 的局域网网关。工具申请和续租与监听同号的端口。Linux 可选自动设置精确到监听 IPv4、协议和端口的 iptables 放行，需要相应权限。Windows 通过系统防火墙配置入站。 |
| 仅建立映射 | TCP 规则可禁用工具内置转发并用固定监听端口，由路由器或已有服务负责接收。 |
| 地址变化脚本 | 高级模式下可在「Webhook 与脚本」里填写命令：公网映射地址变化时用 `sh -c`（Windows 为 `cmd /C`）执行一次，失败后下次检测到映射时重试。命令中可用 `#{ip}`、`#{port}`、`#{address}`，也可读环境变量 `STARPANEL_IP`、`STARPANEL_PORT`、`STARPANEL_ADDRESS`、`STARPANEL_LOCAL`、`STARPANEL_PROTOCOL`、`STARPANEL_RULE_ID`、`STARPANEL_RULE_NAME`。超过 60 秒终止，输出记入规则日志。Docker 镜像基于 busybox，可直接使用 `sh`、`wget` 等命令。 |
| 自身转发检测 | 转发目标与规则实际监听地址相同时拒绝启动，避免转发回环。 |
| HTTPS | TCP 可配置证书链和私钥路径，在宿主终止 TLS。目标本身支持 TLS 时留空，按原样转发。浏览器信任取决于证书和访问域名，文件在启动或重新绑定时读取。 |

状态每秒刷新，后台约每两秒检查网卡 IPv4，地址变化时重新监听。公网映射默认每 15 秒重查一次，实际更新时间还取决于探测耗时。规则详情显示 STUN 观察结果、保活、验证和投递状态。单台 STUN 服务器观察到的地址和端口只能说明映射存在。配置外部探针后，TCP 可测端口握手或实际 HTTPS 请求，UDP 会对规则监听端口做认证往返。暂停验证也会暂停依赖公网验证的 Webhook。

编辑规则时，如果只改了名称、Webhook 或地址变化脚本，保存后原地生效，不重建监听，公网映射保持不变：Webhook 有变化会按新配置重新发送当前映射，脚本有变化会对当前映射执行一次。改了协议、监听、转发目标、STUN、UPnP、验证等运行参数时才会重启该规则，此时本地端口和公网映射可能改变。

在规则详情打开「运行日志」，可按事件类型或级别筛选，查看首次连接、定时与手动检测、映射获得或变化、公网验证、Webhook 每次尝试和重试。每条规则保留最近 300 条日志，编辑和重启后可继续查看，日志位于 `<规则文件>.logs/`。Webhook 日志记录 HTTP 状态、耗时和错误摘要，凭据及请求和响应正文不会写入日志。

### 管理 STUN 服务器

在「STUN 穿透 › STUN 服务器」标签（`/traversal?tab=settings`）分别管理 TCP 和 UDP 列表：每行一个 `host:port`，从上到下依次尝试。列表与内置默认列表相同（或留空）时跟随程序内置列表。「恢复默认」填回内置列表；「从在线列表导入」从在线列表地址取前 16 项填入文本框，确认后再保存。在线列表地址默认是 [always-online-stun](https://github.com/pradt2/always-online-stun) 的文本列表，可改成镜像或自建地址（http/https 直链，每行一个 `host:port`，`#` 后为注释）；导入时使用输入框里的地址，可先试导入再保存。支持 TCP 的公共服务器很少，内置 TCP 列表都使用 80 端口。规则单独填写的服务器列表优先于全局设置，继承全局列表的规则会保留现有监听端口并重新探测。旧版本的手动/远程/自选配置会在升级后自动迁移为当时实际生效的列表。设置保存在规则文件旁的 `rules.json.stun.json`。

### 复用已通的 HTTP 配置

1. 添加一条 TCP STUN 规则。把原先实测通过的监听地址、目标地址及自定义 TCP STUN／保活地址填进规则。若旧进程仍用 `-tcp-listen` 占着同一端口，先停止它，再用 `go run . web` 启动管理界面。
2. 在手机上关闭 Wi-Fi，用移动数据打开 `http://公网IP:公网端口/`，确认返回目标页面。公网地址以规则卡片为准。
3. 要发布 HTTPS 入口时，为目标或工具配置覆盖公开域名的可信证书。在宿主之外运行外部探针，填写规则的公网验证服务和公开域名，再用手机打开卡片中的 HTTPS 链接。
4. 在规则编辑对话框打开「Webhook」。选用「通过公网验证」时，工具验证新 IP 和端口后再按配置投递和重试。

本页参数参考 [Lucky STUN 内网穿透](https://lucky666.cn/docs/modules/stun/)。

## 公网验证服务

STUN 服务器返回的地址只说明映射存在，不代表外部客户端能连进来。配置公网验证服务后，StarPanel 会请它从外网连一次映射地址，通过后才算「公网可达」，Webhook 可以设为验证通过后再发送。StarPanel 与验证服务共用环境变量 `NAT_TRAVERSE_KEY`（至少 32 字节）作为密钥，验证服务只探测请求者自己的公网 IP。

| 部署方式 | 支持 | 说明 |
|---|---|---|
| Cloudflare Worker（推荐） | TCP | 免服务器、免证书、免维护。见 [deploy/verifier-worker](deploy/verifier-worker/README.md)。 |
| `starpanel verify` | TCP、UDP、HTTPS | 在一台外网主机上运行，需要 TLS 证书，见后文「通过 TCP 映射访问本地 Web 服务」。 |

在 STUN 规则「网络与验证」页填写「公网验证服务」地址。TCP 规则不填「公开 HTTPS 域名」时做 TCP 握手验证，填写时检测 HTTPS 可访问且证书可信（需要 `starpanel verify`）。

## 运行状态

左侧「系统 › 运行状态」显示 StarPanel 进程自身的资源占用，用来评估性能和排查泄漏：CPU（100% 表示占满一个核心，与 top 一致）、常驻内存与 Go 堆、所有穿透与转发规则的连接数和转发吞吐、协程数与文件描述符，并画出最近 5 分钟、15 分钟或 1 小时的趋势。下方列出进程、Go 运行时（GC 次数与暂停、堆目标）和宿主或容器（系统负载、内存、cgroup 内存与 CPU 限额）的详情。后台每 5 秒采样一次，只读进程计数器和 `/proc`，在内存里保留最近 1 小时，重启后重新开始。概览页的系统卡片也显示当前 CPU、内存和连接数。接口为 `GET /api/system`（`?brief=1` 不含历史，`?since=<Unix 毫秒>` 只返回之后的采样）。

## 检测本机网络

从[网络诊断](http://127.0.0.1:8789/diagnostics)分别检测 TCP 和 UDP。两种协议都可跟随默认列表，也可保存单独的诊断选点。用于诊断的选择与穿透规则及发布配置独立。用 `-stun` 或 `-tcp-stun` 可覆盖相应协议的默认诊断列表。默认走 IPv4，`-udp-network udp6` 启用诊断 IPv6 时需选用有 IPv6 地址的 STUN 服务器。UDP 默认每 30 秒探测，`-interval 0` 时可手动触发。TCP 按需触发。程序也提供本机只读的 `/api/status`。

UDP 使用同一个本地套接字比较各服务器看到的映射。TCP 的 STUN Binding 也能返回观测到的出口 IP 和端口，每个服务器使用独立的 TCP 连接，所以结果同时显示各自的本地端口。公网 TCP 入站是否可达仍需宿主外的探针或真实客户端验证。不同节点报告的出口 IP 不一致时，可结合本机的分流、透明代理和多出口配置核对。TCP 诊断通过原始 TCP 连接执行。[RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html)

IP 所属国家或地区由 DB-IP Country Lite 在本机查询，覆盖 IPv4、IPv6。诊断页为实际连接的 STUN 地址和观测到的出口地址分别显示地区。地区反映数据库中的网段归属，适合辅助排查分流，代理与实际地理位置仍需结合其它证据判断。 [IP Geolocation by DB-IP](https://db-ip.com/) · [数据版本与授权](internal/ipregion/DATA.md)

| 界面结果 | 含义 |
| --- | --- |
| 已测目的地观察到相同映射 | 这几个 STUN 目的地观察到同一个 IP 和 UDP 端口。仍需测试入站过滤和实际对端可达性。 |
| 映射随目的地变化 | 身份相同的本地套接字向不同目的地发送时，外部映射不同。使用协调服务器观察到的端口打洞可能失败。 |
| 有效目的地不足 | 只有一个或零个有效观测。单个 STUN 返回可以报告其看到的映射。 |
| 已验证双方 UDP 直连 | 两台工具在这一轮测试中完成了双向认证 UDP 探测。结果适用于本次两端的网络及映射。 |

普通 STUN Binding 无法完整判断 NAT 过滤行为、是否有多层 NAT、或任意设备能否访问该 UDP 端口。测试结束后，NAT 映射可能失效或变化。

## 使用公网协调服务器测试两端直连

生成一份随机服务端密钥：

```powershell
$env:NAT_TRAVERSE_KEY = (go run . pair-code)
go run . rendezvous -listen :3478 -public-stun
```

运行协调服务的机器需要有可访问的 UDP 3478 端口。两台测试机器私下配置同样的 `NAT_TRAVERSE_KEY`，分别启动：

```powershell
go run . web -rendezvous rendezvous.example.com:3478 -stun rendezvous.example.com:3478,stun.cloudflare.com:3478
```

在一端的 UI 生成新配对码，把它提供给另一端。两端各选 A 和 B，在 38 秒内启动。优先用两条不同的外网线路测试，例如家宽和手机热点。协调服务器可以看到两端的 IP、端口和配对时序，配对码本身只需两端知道。测试不会转发应用流量，也没有流量中继回退。

`-public-stun` 可选。开启后还会提供限速的标准 STUN Binding 响应，可被普通 STUN 客户端使用。单独测试打洞只需要协调协议，可以省去该选项。

## 通过 TCP 映射访问本地 Web 服务

TCP 模式适用于上游 NAT 允许外部客户端使用该 TCP 映射的网络，例如支持这种映射的 NAT1。工具在同一个本地 IPv4 端口监听访问、发起 STUN/TCP 查询，并定期发送 HTTP HEAD 维持一条独立的出站连接。收到的业务流量由宿主上的工具直接转给目标 Web 服务。STUN 服务和外部探针只参与探测。[Lucky 网络要求](https://www.lucky666.cn/docs/modules/stun/) · [NATMap TCP 模式](https://github.com/heiher/natmap#how-to-use)

TCP 共享端口目前支持 Windows 和 Linux。请使用宿主的具体局域网 IPv4 地址作为监听地址。工具在局域网主机上运行时，如果家用路由器也做 NAT，应将同一个 TCP 通道端口转发到该主机，宿主防火墙也要允许这一端口。规则管理也可选择 NAT-PMP 和 Linux 防火墙自动放行。以下为单条 TCP 映射的命令行用法。

在独立公网机器先启动后文的 `verify`。探针应使用与保活服务器、TCP STUN 服务器不同的公网来源，才能验证其他外部客户端的入站能力。宿主设置同一个 `NAT_TRAVERSE_KEY` 后启动：

```powershell
go run . web -tcp-listen 192.168.1.10:18080 -tcp-target 127.0.0.1:8080 `
  -tcp-tls-cert .\fullchain.pem -tcp-tls-key .\privkey.pem `
  -verify-url https://probe.example.com:9443/verify -public-host home.devices.example.com
```

示例把外部 HTTPS 在工具上解密，再转发给本机 HTTP 8080。证书须覆盖 `-public-host`。如果目标服务已经提供对应的 HTTPS，省略两个 `-tcp-tls-*` 参数，工具会转发原始 TCP 流量。请把目标指向实际应用端口。

管理界面会显示保活状态、STUN 看到的公网 TCP 地址，以及外部 HTTPS 验证结果。先在测试域名上确认 A 记录指向观察到的 IP。关闭手机 Wi-Fi，用移动数据在浏览器打开界面显示的 HTTPS 地址，确认页面是目标服务。完成实测后，给同一条启动命令加上 `-webhook https://updates.example.com/nat`。工具会在每轮检查时自动验证新映射，成功后才发布该 IP 和端口。浏览器使用的端口以 STUN 观察且探针验证的端口为准。

默认 TCP STUN 地址来自 Metered、腾讯云和 Cloudflare，可用 `-tcp-stun` 替换列表。也可在外部主机上运行 `go run . stun-tcp -listen :3478`，再把公网域名和端口传给 `-tcp-stun`。保活地址由 `-tcp-keepalive` 配置，需要支持 HTTP 持久连接，默认使用 `https://www.baidu.com/`（国内访问快且稳定）。TCP 映射默认每 15 秒重新观察，可用 `-tcp-interval` 调整。检测失败（没拿到映射或保活失败）时，会先以 3 秒间隔快速重试 3 次，再回到正常间隔，以便映射丢失后尽快恢复。

## Webhook 和动态 DNS

在 STUN 规则编辑对话框的「Webhook」页配置请求地址、方法、Bearer Token、自定义请求头和请求体。请求地址支持 HTTPS，也支持内网 `http://` 接口；HTTP 为明文传输，Token 和请求头会被明文发送，界面会给出提示，只建议用于可信的局域网。支持 GET、POST、PUT、PATCH、DELETE、HEAD 和 OPTIONS。请求地址、请求体和自定义请求头值可使用以下变量。

| 变量 | 内容 |
| --- | --- |
| `#{ip}`、`#{port}`、`#{address}` | 公网 IP、端口和组合地址 |
| `#{rule_id}`、`#{rule_name}` | 规则 ID 和名称 |
| `#{protocol}`、`#{event}` | TCP 或 UDP 协议值和触发事件 |

GET 和 HEAD 使用地址查询参数或请求头传值。选用 POST 时可直接使用以下请求体。

```json
{"type":"domain","key":"go.example.com","target":"https://home.example.com:#{port}"}
```

默认在公网验证成功后投递。若需要靠 Webhook 先写入 DDNS 或跳转，可选择「获得 STUN 公网映射」。成功状态默认接受 HTTP 2xx，也可填写 `200,204` 或 `2xx` 等状态表达式。配置成功关键字后，响应体前 1 MiB 还须包含该字符串，匹配区分大小写；JSON 响应里 `"success":false` 也包含 `success`，关键字宜写完整的键值，如 `"state":"success"`。单次超时可设为 1–60 秒，默认 8 秒。首次失败后可追加 0–10 次重试，可选固定间隔或指数退避，单次等待最长 300 秒。公网映射变化后按新地址触发投递。

接收方返回成功不代表已经生效：并发写入互相覆盖、缓存、最终一致的存储都可能让它对外仍是旧地址。可在「回读校验」填写回读地址（对外提供地址的公开 URL，如跳转链接或纯文本地址接口）和期望内容（如 `:#{port}`、`#{address}`）。每次投递成功后用 GET 读取回读地址，不跟随跳转、不携带 Token 和请求头，检查 `Location` 与响应正文是否包含期望内容；最多等约 2 分钟，仍不一致就重新投递，共 3 轮，都不一致则判定失败。通过后每 10 分钟再回读一次，发现被改回旧地址会重新投递。列表中的 Webhook 状态据此显示「已确认」。

规则和全局 Webhook 的 Token、请求头随配置明文返回并显示在编辑框中，便于核对和维护；清空即删除。

多条规则共用同一接口时，可在 Webhook 页点「保存为全局 Webhook」，其它规则勾选「使用全局 Webhook」即可复用地址、Token、请求体模板和重试设置；请求体里用 `#{rule_name}`、`#{port}` 区分各条规则。修改全局配置立即作用于所有使用它的规则，按新配置重新发送当前映射，不会重建监听。全局配置保存在 `<规则文件>.webhook.json`（权限 0600），不会写进规则文件。

点击「测试发送」可用当前表单配置向接收端发出一次真实请求，并查看 HTTP 状态、耗时、关键字匹配和错误摘要。可使用当前映射或手动填写替换变量用的测试地址。测试不用先保存规则或通过公网探针，也不会自动重试。接收端可能实际更新记录，联调时可选测试记录或独立接收地址。

「POST · 默认事件 JSON」选项和旧命令行参数 `-webhook` 延续 HTTPS POST 事件格式。可用 `NAT_TRAVERSE_WEBHOOK_TOKEN` 为此模式提供 Bearer Token。规则内置事件附带 `rule_id` 和 `rule_name`。Webhook 接收端负责写入 DNS 或更新跳转。

| 事件 | 发送条件 | 接收端用途 |
| --- | --- | --- |
| `udp_mapping_observed` | 启用 `-publish-udp`，探测至少得到一个公网映射且所有有效结果一致 | 记录观察到的 UDP 地址。地址或端口变化时更新。 |
| `udp_punch_verified` | 启用 `-publish-udp`，一次双端打洞成功并获得公网映射 | 记录一次针对特定对端的直连结果。 |
| `udp_endpoint_verified` | UDP 规则的公网探针收到认证回复 | 更新 UDP 客户端使用的地址和端口。 |
| `https_endpoint_verified` | 配置外部探针，实际 TCP/TLS 和 HTTP 检查成功 | 使用同一条消息的 `dns` 更新 DDNS，使用 `https_url` 更新浏览器跳转。 |

事件均有 `event`、`transport`、`address`、`port` 和 `checked_at`。HTTPS 验证事件额外携带 `dns` 和 `https_url`。普通浏览器的 HTTPS 入口使用验证过的 TCP 规则。

### 配置外部 HTTPS 探针

探针验证公网 TCP 入口，包括本工具获得的 TCP 映射、路由器提供的 TCP 映射，以及宿主可入站的公网 IPv6。宿主的 HTTPS 服务须持有对应域名的有效证书，且根路径返回 2xx。

在宿主 NAT 之外启动探针，配置探针域名的可信证书。探针要直接收到宿主连接，才能使用连接来源地址。探针域名可只配 A 或 AAAA，将测量限制在需要发布的 IP 版本。

```powershell
go run . verify -listen :9443 -domain devices.example.com -tls-cert fullchain.pem -tls-key privkey.pem
```

如果 TCP 入口由其他程序或路由器管理，宿主设置相同的 `NAT_TRAVERSE_KEY` 并指定端口：

```powershell
go run . web -verify-url https://probe.example.com:9443/verify -public-host home.devices.example.com -public-port 8443 -webhook https://updates.example.com/nat
```

规则管理中填写同一服务的 `https://probe.example.com:9443/verify`。探针和宿主使用相同的 `NAT_TRAVERSE_KEY`。公网连接到探针的来源 IP 必须与 STUN 观察到的 IPv4 一致。验证 HTTPS 时会按公开域名验证 TLS 证书，并检查 `GET /`。

如果另一个程序负责 TCP 端口映射，可用 `-public-port-file .\public-port.txt` 代替 `-public-port`。工具每轮读取文件中的新端口，再由探针沿宿主的来源 IP 验证入口。

一次验证成功的事件如下：

```json
{
  "event": "https_endpoint_verified",
  "transport": "tcp",
  "address": "203.0.113.10",
  "port": 8443,
  "dns": {
    "name": "home.devices.example.com",
    "type": "A",
    "value": "203.0.113.10"
  },
  "https_url": "https://home.devices.example.com:8443/",
  "checked_at": "2026-11-22T01:30:00Z"
}
```

A/AAAA 记录保存 IP，由另一个稳定 HTTPS 地址的临时跳转携带端口，例如 `https://go.example.com/home`。IP 或端口变更后，下一次验证成功会重新发送；发送失败会在下一轮重新验证并尝试。验证失败时工具停止发布该地址，接收端已有的 DNS 和跳转不会自动删除。完全处于 CGNAT、只有 UDP 能打洞的环境，目前可以验证工具之间的直连。若要让手机浏览器利用这条通道，后续需要让它作为 WebRTC/ICE 对端参与信令和连接。

## 本地验证

```sh
go test ./...
go vet ./...
(cd web && pnpm tsc -b && pnpm test)
```

管理界面在 `web/`（React + `@star/ui`），开发时先用 `go run . web -listen 127.0.0.1:18789` 启动后端，再在 `web/` 运行 `pnpm dev`，接口自动代理到后端。

标准参考：[STUN](https://www.rfc-editor.org/rfc/rfc8489.html)、[NAT 行为探测](https://www.rfc-editor.org/rfc/rfc5780.html)、[UDP 打洞](https://www.rfc-editor.org/rfc/rfc5128.html)、[ICE](https://www.rfc-editor.org/rfc/rfc8445.html)。

## 开发者：部署到自己的远端 Docker 主机

开发时可用本机交叉编译 + 预编译镜像的方式，把当前代码快速部署到通过 SSH 管理的主机（不依赖已发布的镜像）：

```bash
cp scripts/deploy.env.example .local/deploy.env   # 填写 DEPLOY_HOST（SSH 免密）、DEPLOY_TEST_LISTEN
scripts/deploy.sh        # 部署到测试实例：编译、上传、重建容器、健康检查；失败自动回滚到上一版
scripts/deploy.sh -t     # 先跑 go test
scripts/deploy.sh -n     # 演练：只上传，不重启
scripts/deploy.sh -p -t  # 测试实例验证通过后，再更新正在使用的生产实例
```

默认目标是测试实例（`DEPLOY_TEST_DIR`，默认 `docker/starpanel-test`），只有加 `-p` 才会重启生产实例（`DEPLOY_DIR`）。测试实例首次部署时自动初始化：复制生产的 `compose.yaml`、`.env`、`.secrets/`，生成监听 `DEPLOY_TEST_LISTEN` 的 `compose.override.yaml`。它的 compose 项目名、容器和数据卷都独立，从空数据开始，不会和生产的规则或 DDNS 任务互相影响。两个实例都使用 host 网络，所以在测试实例里建穿透规则时，监听端口不要和生产重复。

生产目录需已有 `compose.yaml`、`.env`、`.secrets/` 与用于覆盖监听地址的 `compose.override.yaml`；脚本只替换二进制和 `deploy/Dockerfile.prebuilt`，不会改动这些本地配置和数据卷。

测试时可用 `scripts/login.sh [页面]` 快速登录测试实例（`scripts/login.sh -p [页面]` 登录生产）：它显示账号，把密码放进剪贴板（不会打印），并打开管理页面（取的是 `.secrets` 里的初始账号密码，在网页改过后以你设置的为准）；登录页勾选「保持登录」后，一段时间内无需重复输入。
