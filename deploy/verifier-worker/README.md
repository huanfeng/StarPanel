# StarPanel 公网验证服务（Cloudflare Worker 版）

让 StarPanel 在「通过公网验证后发送 Webhook」前，从外网实际连一次 STUN 映射地址，确认外部客户端真能连进来。
与 `starpanel verify` 使用同一协议，部署在 Cloudflare Workers 上：不需要服务器、证书和维护，免费额度足够。

- **只支持 TCP**：从 Cloudflare 的网络向映射地址做一次 TCP 握手。UDP 规则请用自建的 `starpanel verify`。
- **只探测请求者自己的 IP**：映射地址的 IP 必须等于请求的来源 IP（`CF-Connecting-IP`，由 Cloudflare 写入），
  不能被拿来扫描别人的端口；另外拒绝内网、保留地址和 25 端口。
- **需要共享密钥**：与 StarPanel 的 `NAT_TRAVERSE_KEY` 相同，至少 32 字节。

## 部署

```sh
cd deploy/verifier-worker
pnpm install
pnpm wrangler login                  # 首次使用时登录 Cloudflare
pnpm wrangler secret put VERIFY_KEY  # 粘贴与 StarPanel 相同的 NAT_TRAVERSE_KEY
pnpm run deploy -- --domain verify.example.com   # 绑定自己在 Cloudflare 上的域名
```

生成密钥可用 `openssl rand -hex 32`。部署后打开 `https://verify.example.com/health`，应返回 `StarPanel verifier (TCP)`。

**在国内使用必须绑定自定义域名**：国内网络访问 `*.workers.dev` 常被重置连接，StarPanel 会连不上验证服务。
`--domain` 会在该域名的 Cloudflare 区域里自动建 DNS 记录和证书；之后重新部署也要带上同一个 `--domain`。
域名只在命令行传入，不写进 `wrangler.toml`。

验证服务按请求的来源 IP 判断，StarPanel 固定用 IPv4 访问它；手动用 curl 测试时也要加 `-4`，否则走 IPv6 出口会返回
`probe requires the same direct public source address`。

## StarPanel 配置

1. 在 StarPanel 的环境变量里设置同一个 `NAT_TRAVERSE_KEY`（Docker 部署写进 `.env`），重启生效。
2. 在 STUN 规则的「网络与验证」页，「公网验证服务」填 `https://verify.example.com/verify`
   （StarPanel 会请求其下的 `/verify/reachability`）。TCP 规则不填「公开 HTTPS 域名」时即做 TCP 握手验证。
3. 「Webhook」页的触发条件选「通过公网验证」。

## 本地测试

```sh
echo "VERIFY_KEY=$(openssl rand -hex 24)" > .dev.vars
pnpm dev
curl -X POST http://127.0.0.1:8787/verify/reachability \
  -H "Authorization: Bearer <VERIFY_KEY>" -H "CF-Connecting-IP: 203.0.113.7" \
  -d '{"protocol":"tcp","endpoint":"203.0.113.7:41401"}'
```

本地运行时来源 IP 取自手动传入的 `CF-Connecting-IP`，握手从本机发出；线上由 Cloudflare 写入真实来源 IP。

## 响应

| 状态 | 含义 |
|---|---|
| 200 | 握手成功，返回 `{"event":"tcp_endpoint_verified","transport":"tcp","address":…,"port":…,"checked_at":…}` |
| 400 | 请求格式不对、地址不是公网 IPv4，或映射 IP 与来源 IP 不一致 |
| 401 | 密钥不对 |
| 501 | UDP（本服务不支持） |
| 502 | 4 秒内握手失败：映射在外网不可达 |
