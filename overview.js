"use strict";

const byID = (id) => document.getElementById(id);
const connection = byID("connection-status");
const POLL_MS = 5000;
const MAX_ITEMS = 6;
const EXPIRING_DAYS = 14;
const DAY_MS = 86400000;

const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const dayFormat = new Intl.DateTimeFormat("zh-CN", { year: "numeric", month: "2-digit", day: "2-digit" });

const tlsLabels = {
  "self-signed": "自签名证书（浏览器会提示不受信任）",
  custom: "自备证书",
  none: "明文 HTTP（仅回环地址）",
};
const phaseLabels = {
  disabled: "已停用", starting: "正在启动", observed: "已发现映射", reachable: "公网连通", error: "异常",
};
const ddnsPhases = {
  ok: ["正常", "reachable"], error: ["异常", "error"], disabled: ["已停用", ""],
  starting: ["启动中", "starting"], checking: ["检测中", "starting"],
};
const ddnsResults = { created: "已创建", updated: "已更新", unchanged: "无变化", error: "失败" };
const providerLabels = { cloudflare: "Cloudflare", webhook: "Webhook" };
const acmeStates = {
  valid: ["有效", "reachable"], error: ["异常", "error"], expired: ["已过期", "error"],
  pending: ["申请中", "starting"], issuing: ["申请中", "starting"], renewing: ["续期中", "starting"],
};

let timer = 0;
let inflight = false;
let lastData = null;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

function whenChanged(node, value, render) {
  const stamp = JSON.stringify(value);
  if (node.dataset.stamp !== stamp) {
    node.dataset.stamp = stamp;
    render(node);
  }
}

function link(href, text, className) {
  const node = element("a", className, text);
  node.href = href;
  return node;
}

function setConnection(failed) {
  connection.dataset.state = failed ? "offline" : "live";
  setText(connection, failed ? "连接中断，正在重试" : "实时同步");
}

function formatTime(value) {
  if (!value || value.startsWith("0001-")) return "";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "" : dateFormat.format(date);
}

function formatUptime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor(total % 86400 / 3600);
  const minutes = Math.floor(total % 3600 / 60);
  if (days) return `${days} 天 ${hours} 小时 ${minutes} 分`;
  if (hours) return `${hours} 小时 ${minutes} 分`;
  if (minutes) return `${minutes} 分 ${total % 60} 秒`;
  return `${total} 秒`;
}

function badge(text, kind) {
  return element("span", "status" + (kind ? " " + kind : ""), text);
}

function protocolTag(protocol) {
  const node = element("span", "protocol", String(protocol || "").toUpperCase());
  if (protocol === "udp") node.classList.add("udp");
  return node;
}

let copyTimer = 0;
function copyButton(value, label) {
  const button = element("button", "copy-button", "复制");
  button.type = "button";
  button.setAttribute("aria-label", "复制" + label);
  button.addEventListener("click", async () => {
    const live = byID("copy-live");
    let ok = true;
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      ok = false;
    }
    setText(button, ok ? "已复制" : "复制失败");
    setText(live, ok ? `已复制${label}：${value}` : "无法写入剪贴板，请手动选中复制。");
    setTimeout(() => {
      setText(button, "复制");
      clearTimeout(copyTimer);
      copyTimer = setTimeout(() => setText(live, ""), 1000);
    }, 1500);
  });
  return button;
}

function guide(text, href, action) {
  const box = element("div", "ov-guide");
  box.append(element("p", null, text), link(href, action, "ov-guide-link"));
  return box;
}

function more(total, href) {
  if (total <= MAX_ITEMS) return null;
  return link(href, `还有 ${total - MAX_ITEMS} 项，查看全部`, "ov-more");
}

function itemList(items, href, build) {
  const ul = element("ul", "ov-items");
  for (const item of items.slice(0, MAX_ITEMS)) ul.append(build(item));
  const extra = more(items.length, href);
  return extra ? [ul, extra] : [ul];
}

function itemHead(name, ...tags) {
  const head = element("div", "ov-item-head");
  head.append(element("strong", "ov-item-name", name || "（未命名）"), ...tags);
  return head;
}

function detail(...nodes) {
  const row = element("div", "ov-item-detail");
  row.append(...nodes);
  return row;
}

function dim(text) {
  return element("span", "ov-dim", text);
}

function daysUntil(value, now) {
  const time = Date.parse(value);
  return Number.isNaN(time) ? null : Math.ceil((time - now) / DAY_MS);
}

// ---------------------------------------------------------------- 各卡片的视图模型

function buildStun(block) {
  const items = block.items ?? [];
  return {
    sub: `共 ${block.total} 条 · 已启用 ${block.enabled} · 公网连通 ${block.public} · 已发现映射 ${block.observed}`,
    alerts: block.error,
    alertText: `${block.error} 项异常`,
    items,
    render() {
      if (!block.total && !items.length) return [guide("还没有 STUN 穿透规则。", "/traversal", "添加穿透规则")];
      return itemList(items, "/traversal", (item) => {
        const phase = Object.hasOwn(phaseLabels, item.phase) ? item.phase : (item.enabled ? "starting" : "disabled");
        const li = element("li", "ov-item");
        li.dataset.phase = phase;
        li.append(
          itemHead(item.name, protocolTag(item.protocol), badge(phaseLabels[phase], phase === "disabled" ? "" : phase)),
          detail(...(item.mapped
            ? [element("code", "mono", item.mapped), copyButton(item.mapped, "公网地址")]
            : [dim(item.enabled ? "暂无公网映射" : "规则已停用")])),
        );
        const extra = [item.verification, formatTime(item.updated_at) && "更新于 " + formatTime(item.updated_at)].filter(Boolean);
        if (extra.length) li.append(detail(dim(extra.join(" · "))));
        return li;
      });
    },
  };
}

function buildForward(block) {
  const items = block.items ?? [];
  return {
    sub: `共 ${block.total} 条 · 已启用 ${block.enabled} · 监听正常 ${block.listening}`,
    alerts: block.error,
    alertText: `${block.error} 项异常`,
    items,
    render() {
      if (!block.total && !items.length) return [guide("还没有端口转发规则。", "/forward", "添加转发规则")];
      return itemList(items, "/forward", (item) => {
        const phase = Object.hasOwn(phaseLabels, item.phase) ? item.phase : (item.enabled ? "starting" : "disabled");
        const li = element("li", "ov-item");
        li.dataset.phase = phase;
        const text = phase === "reachable" ? "监听正常" : phaseLabels[phase];
        li.append(
          itemHead(item.name, protocolTag(item.protocol), badge(text, phase === "disabled" ? "" : phase)),
          detail(element("code", "mono", item.listen || "—"), element("span", "ov-arrow", "→"), element("code", "mono", item.target || "—")),
        );
        return li;
      });
    },
  };
}

function buildDDNS(block) {
  const items = block.items ?? [];
  return {
    sub: `共 ${block.total} 个任务 · 已启用 ${block.enabled_tasks} · 正常 ${block.ok}`,
    alerts: block.error,
    alertText: `${block.error} 项异常`,
    items,
    render() {
      if (!block.total && !items.length) return [guide("还没有 DDNS 任务。", "/ddns", "添加 DDNS 任务")];
      return itemList(items, "/ddns", (item) => {
        const [text, kind] = ddnsPhases[item.phase] ?? [item.phase || "未知", ""];
        const li = element("li", "ov-item");
        li.dataset.phase = item.phase;
        li.append(itemHead(item.name, dim(providerLabels[item.provider] ?? item.provider ?? ""), badge(text, kind)));
        const domains = (item.domains ?? []).join("、");
        if (domains) li.append(detail(element("span", "ov-domains", domains)));
        const ips = [item.ipv4 && ["IPv4", item.ipv4], item.ipv6 && ["IPv6", item.ipv6]].filter(Boolean);
        if (ips.length) {
          const nodes = [];
          for (const [label, value] of ips) nodes.push(dim(label), element("code", "mono", value));
          li.append(detail(...nodes));
        }
        const result = ddnsResults[item.last_result] ?? item.last_result;
        const when = formatTime(item.checked_at);
        if (result || when) li.append(detail(dim([result, when && "检测于 " + when].filter(Boolean).join(" · "))));
        if (item.error) li.append(element("p", "ov-error", item.error));
        return li;
      });
    },
  };
}

function buildProxy(block) {
  const listeners = block.listeners ?? [];
  const bad = listeners.filter((entry) => entry.state === "error");
  return {
    sub: `站点 ${block.sites} 个 · 已启用 ${block.enabled_sites} · 请求 ${block.requests} 次 · 错误 ${block.errors} 次`,
    alerts: bad.length,
    alertText: `${bad.length} 个监听异常`,
    items: listeners,
    render() {
      if (!listeners.length && !block.sites) return [guide("还没有反代站点。", "/proxy", "添加反代站点")];
      const nodes = [];
      if (listeners.length) {
        nodes.push(...itemList(listeners, "/proxy", (entry) => {
          const li = element("li", "ov-item");
          li.dataset.phase = entry.state;
          const ok = entry.state === "listening";
          li.append(
            itemHead(entry.name, badge(ok ? "监听中" : entry.state === "error" ? "异常" : entry.state || "未知", ok ? "reachable" : "error")),
            detail(element("code", "mono", entry.addr || "—")),
          );
          if (entry.error) li.append(element("p", "ov-error", entry.error));
          return li;
        }));
      } else {
        nodes.push(guide("没有正在监听的端口。", "/proxy", "查看 Web 反代"));
      }
      return nodes;
    },
  };
}

function buildACME(block, now) {
  const items = (block.items ?? []).map((item) => ({ ...item, days: item.not_after ? daysUntil(item.not_after, now) : null }));
  const soon = items.filter((item) => item.days !== null && item.days <= EXPIRING_DAYS && item.state !== "error");
  const failed = items.filter((item) => item.state === "error" || item.error);
  const count = Math.max(block.error + (block.expiring_soon ?? 0), failed.length + soon.length);
  return {
    sub: `共 ${block.total} 张 · 有效 ${block.valid}${block.expiring_soon ? ` · ${block.expiring_soon} 张即将到期` : ""}`,
    alerts: count,
    alertText: `${count} 项需处理`,
    items,
    render() {
      if (!block.total && !items.length) return [guide("还没有自动申请的证书。", "/proxy", "前往申请证书")];
      return itemList(items, "/proxy", (item) => {
        const [text, kind] = acmeStates[item.state] ?? [item.state || "未知", ""];
        const li = element("li", "ov-item");
        li.dataset.phase = item.state;
        li.append(itemHead((item.domains ?? []).join("、"), dim(item.challenge || ""), badge(text, kind)));
        if (item.days !== null) {
          const expiring = item.days <= EXPIRING_DAYS;
          const label = item.days < 0 ? `已过期 ${-item.days} 天` : item.days === 0 ? "今天到期" : `还剩 ${item.days} 天`;
          const countdown = element("strong", "ov-countdown" + (expiring ? " is-warn" : ""), label);
          const date = Date.parse(item.not_after);
          li.append(detail(countdown, dim("到期 " + dayFormat.format(date))));
        }
        if (item.error) li.append(element("p", "ov-error", item.error));
        return li;
      });
    },
  };
}

// ---------------------------------------------------------------- 渲染

function renderCard(name, enabled, offHref, view) {
  const card = byID("card-" + name);
  const sub = card.querySelector(".ov-card-sub");
  const alert = card.querySelector(".ov-alert");
  const body = card.querySelector(".ov-card-body");
  if (!enabled) {
    card.dataset.state = "off";
    setText(sub, "已关闭 · 不占用资源");
    alert.hidden = true;
    whenChanged(body, "off", (node) => node.replaceChildren(guide("此功能当前已关闭，已有配置会保留。", offHref, "前往开启")));
    return;
  }
  const model = view();
  card.dataset.state = model.alerts ? "alert" : "ok";
  setText(sub, model.sub);
  alert.hidden = !model.alerts;
  if (model.alerts) setText(alert, model.alertText);
  whenChanged(body, [model.sub, model.items], (node) => node.replaceChildren(...model.render()));
}

function attentionEntries(data, now) {
  const found = [];
  const add = (text, href) => found.push({ text, href });
  const rules = data.rules ?? {};
  if (rules.enabled) {
    for (const item of rules.stun?.items ?? []) if (item.phase === "error") add(`STUN 穿透「${item.name}」异常`, "/traversal");
    for (const item of rules.forward?.items ?? []) if (item.phase === "error") add(`端口转发「${item.name}」异常`, "/forward");
    if (!(rules.stun?.items ?? []).some((item) => item.phase === "error") && rules.stun?.error) add(`${rules.stun.error} 条 STUN 穿透规则异常`, "/traversal");
    if (!(rules.forward?.items ?? []).some((item) => item.phase === "error") && rules.forward?.error) add(`${rules.forward.error} 条端口转发规则异常`, "/forward");
  }
  const ddns = data.ddns ?? {};
  if (ddns.enabled) {
    const bad = (ddns.items ?? []).filter((item) => item.phase === "error");
    for (const item of bad) add(`DDNS「${item.name}」更新失败${item.error ? "：" + item.error : ""}`, "/ddns");
    if (!bad.length && ddns.error) add(`${ddns.error} 个 DDNS 任务异常`, "/ddns");
  }
  const proxy = data.proxy ?? {};
  if (proxy.enabled) {
    for (const entry of proxy.listeners ?? []) {
      if (entry.state === "error") add(`Web 反代监听 ${entry.name || entry.addr} 异常${entry.error ? "：" + entry.error : ""}`, "/proxy");
    }
  }
  const acme = data.acme ?? {};
  if (acme.enabled) {
    let flagged = 0;
    for (const item of acme.items ?? []) {
      const domains = (item.domains ?? []).join("、");
      const days = item.not_after ? daysUntil(item.not_after, now) : null;
      if (item.state === "error" || item.error) {
        add(`证书 ${domains} 异常${item.error ? "：" + item.error : ""}`, "/proxy");
        flagged++;
      } else if (days !== null && days <= EXPIRING_DAYS) {
        add(`证书 ${domains} ${days < 0 ? "已过期" : days === 0 ? "今天到期" : `将在 ${days} 天后到期`}`, "/proxy");
        flagged++;
      }
    }
    if (!flagged && (acme.error || acme.expiring_soon)) add(`${acme.error + (acme.expiring_soon ?? 0)} 张证书需要处理`, "/proxy");
  }
  return found;
}

function renderAttention(entries) {
  const box = byID("attention");
  const title = byID("attention-title");
  const list = byID("attention-list");
  box.dataset.state = entries.length ? "warn" : "ok";
  setText(title, entries.length ? `需要关注（${entries.length} 项）` : "一切正常");
  list.hidden = entries.length === 0;
  whenChanged(list, entries, (node) => {
    node.replaceChildren(...entries.map((entry) => {
      const li = element("li");
      li.append(link(entry.href, entry.text));
      return li;
    }));
  });
}

const featureLinks = { rules: "/traversal", ddns: "/ddns", proxy: "/proxy", acme: "/proxy" };

function renderFeatures(features) {
  const row = byID("feature-row");
  whenChanged(row, features, (node) => {
    node.replaceChildren(...features.map((feature) => {
      const li = element("li");
      const anchor = link(featureLinks[feature.name] ?? "/", "", "ov-feature " + (feature.enabled ? "is-on" : "is-off"));
      anchor.append(
        element("span", "ov-feature-dot"),
        element("span", "ov-feature-label", feature.label || feature.name),
        element("span", "ov-feature-state", feature.enabled ? "已开启" : "已关闭"),
      );
      li.append(anchor);
      return li;
    }));
  });
}

function render(data) {
  const now = Date.now();
  const system = data.system ?? {};
  setText(byID("sys-listen"), system.listen || "—");
  setText(byID("sys-tls"), tlsLabels[system.tls] ?? (system.tls || "—"));
  setText(byID("sys-uptime"), formatUptime(system.uptime_seconds));
  setText(byID("sys-version"), system.version || "—");
  renderFeatures(Array.isArray(data.features) ? data.features : []);

  const rules = data.rules ?? {};
  renderCard("stun", rules.enabled, "/traversal", () => buildStun(withDefaults(rules.stun, { total: 0, enabled: 0, public: 0, observed: 0, error: 0 })));
  renderCard("forward", rules.enabled, "/forward", () => buildForward(withDefaults(rules.forward, { total: 0, enabled: 0, listening: 0, error: 0 })));
  renderCard("ddns", data.ddns?.enabled, "/ddns", () => buildDDNS(withDefaults(data.ddns, { total: 0, enabled_tasks: 0, ok: 0, error: 0 })));
  renderCard("proxy", data.proxy?.enabled, "/proxy", () => buildProxy(withDefaults(data.proxy, { sites: 0, enabled_sites: 0, requests: 0, errors: 0 })));
  renderCard("acme", data.acme?.enabled, "/proxy", () => buildACME(withDefaults(data.acme, { total: 0, valid: 0, error: 0, expiring_soon: 0 }), now));
  renderAttention(attentionEntries(data, now));
}

function withDefaults(block, defaults) {
  return { ...defaults, ...(block ?? {}) };
}

// ---------------------------------------------------------------- 轮询

async function refresh() {
  if (inflight) return;
  inflight = true;
  try {
    const response = await fetch("/api/overview", {
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal: AbortSignal.timeout(8000),
    });
    if (response.status === 401) {
      location.assign("/login");
      return;
    }
    const data = await response.json().catch(() => null);
    if (!response.ok || !data || typeof data !== "object") throw new Error("overview unavailable");
    lastData = data;
    render(data);
    setConnection(false);
  } catch {
    setConnection(true);
    if (!lastData) {
      const title = byID("attention-title");
      byID("attention").dataset.state = "loading";
      setText(title, "暂时无法读取状态，页面会自动重试");
    }
  } finally {
    inflight = false;
  }
}

function schedule() {
  clearTimeout(timer);
  timer = setTimeout(async () => {
    if (!document.hidden) await refresh();
    schedule();
  }, POLL_MS);
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    clearTimeout(timer);
  } else {
    refresh();
    schedule();
  }
});

refresh();
schedule();
