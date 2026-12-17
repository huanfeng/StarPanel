"use strict";
// 证书页（ACME 自动证书）。从反向代理页拆出；通用小函数与 proxy.js 各保留一份，两页互不依赖。

const byID = (id) => document.getElementById(id);
const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const POLL_MS = 3000;
const logLevels = { info: "信息", success: "成功", warn: "警告", error: "错误" };
const logDateFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const hostPattern = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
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
function formatTime(value, format = dateFormat) {
  if (!value || String(value).startsWith("0001-")) return "";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "" : format.format(date);
}
function createButton(label, action, className) {
  const button = element("button", className, label);
  button.type = "button";
  button.addEventListener("click", action);
  return button;
}
function fact(label, className) {
  const wrap = element("div", "ddns-fact");
  const dd = element("dd", className);
  wrap.append(element("dt", null, label), dd);
  return { wrap, dd };
}
function lines(text) {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}
function httpURL(value) {
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") && Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

async function request(path, { method = "GET", body, timeout = 8000, csrf = "" } = {}) {
  const headers = { Accept: "application/json" };
  if (method !== "GET") {
    if (!csrf) throw new Error("尚未连接管理服务，请稍后重试。");
    headers["X-CSRF-Token"] = csrf;
  }
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(timeout),
  });
  if (response.status === 204) return null;
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(data?.error || `请求失败（HTTP ${response.status}）。`);
  return data;
}

/* =====================================================================
 * ACME 自动证书（独立功能 acme，页面内区块 <section data-feature-section="acme">）
 * 区块关闭（功能开关或 API 返回 disabled:true）时不发起任何 /api/acme 请求。
 * ===================================================================== */

const acmeSection = document.querySelector('[data-feature-section="acme"]');
const acmeForm = byID("acme-settings-form");
const acmeList = byID("acme-list");
const acmeEditor = byID("acme-cert-editor");
const acmeCertForm = byID("acme-cert-form");
const acmeNotice = byID("acme-notice");
const acmeCards = new Map();
const acmeActive = new Set();
const acmeStates = { pending: "待签发", issuing: "签发中", valid: "有效", error: "失败" };
const acmeStateClass = { pending: "", issuing: "starting", valid: "reachable", error: "error" };
const acmeChallenges = { "http-01": "http-01 验证", "dns-01": "dns-01 验证" };
const certDateFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
});

let acmeToken = "";
let acmeSettings = null;
let acmeEntries = new Map();
let acmeReadVersion = 0;
let acmeLastSync = "";
let acmeOffline = false;
let acmeDirty = false;
let acmeSaving = false;
let acmeNoticeTimer = 0;
let acmeEditingID = null;
let acmeEditingCert = null;
let acmeEditorSaving = false;
let acmeEditorTrigger = null;
let acmeStopped = false;

function acmeSetNotice(message, isError = false) {
  clearTimeout(acmeNoticeTimer);
  acmeNotice.classList.toggle("error-text", isError);
  setText(acmeNotice, message);
  if (message && !isError) acmeNoticeTimer = setTimeout(() => setText(acmeNotice, ""), 5000);
}

function acmeRequest(path, options = {}) {
  return request(path, { ...options, csrf: acmeToken });
}

function acmePath(id) {
  return "/api/acme/certs/" + encodeURIComponent(id);
}

function acmeIsOff() {
  return acmeStopped || !acmeSection || Boolean(window.EasyUI?.featureOff) || Boolean(window.EasyUI?.isFeatureOff("acme"));
}

/* ---------- 设置 ---------- */

function actl(name) {
  return acmeForm.elements.namedItem(name);
}

function acmeFormState() {
  byID("acme-directory-field").hidden = actl("ca").value !== "custom";
  const tokenSet = Boolean(acmeSettings?.cloudflare_token_set);
  byID("acme-token-clear-wrap").hidden = !tokenSet;
  const clearing = tokenSet && actl("clear_token").checked;
  actl("cloudflare_token").disabled = clearing;
  actl("cloudflare_token").placeholder = clearing ? "保存后将清除已保存的 Token" : tokenSet ? "已设置，留空保留" : "";
}

function fillAcmeSettings(value) {
  actl("enabled").checked = Boolean(value.enabled);
  actl("email").value = value.email ?? "";
  actl("accept_tos").checked = Boolean(value.accept_tos);
  actl("ca").value = value.ca || "letsencrypt";
  actl("directory_url").value = value.directory_url ?? "";
  actl("dns_provider").value = value.dns_provider || "cloudflare";
  actl("cloudflare_token").value = "";
  actl("clear_token").checked = false;
  actl("renew_before_days").value = value.renew_before_days ?? "";
  actl("check_interval_hours").value = value.check_interval_hours ?? "";
  acmeFormState();
}

function positiveInt(input, label) {
  const text = input.value.trim();
  if (!/^\d+$/.test(text) || Number(text) < 1) throw new Error(label + "须为不小于 1 的整数。");
  return Number(text);
}

function acmeSettingsFromForm() {
  const enabled = actl("enabled").checked;
  const email = actl("email").value.trim();
  const acceptTos = actl("accept_tos").checked;
  const ca = actl("ca").value;
  const directory = actl("directory_url").value.trim();
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("邮箱格式不正确。");
  if (ca === "custom") {
    if (!directory) throw new Error("请填写自定义 CA 目录地址。");
    if (!httpURL(directory)) throw new Error("自定义 CA 目录地址须为有效的 http(s) URL。");
  }
  if (enabled && !email) throw new Error("启用自动签发前请填写邮箱。");
  if (enabled && !acceptTos) throw new Error("启用自动签发前需同意证书颁发机构的服务条款。");
  const body = {
    enabled,
    email,
    accept_tos: acceptTos,
    ca,
    directory_url: ca === "custom" ? directory : "",
    dns_provider: actl("dns_provider").value || "cloudflare",
    renew_before_days: positiveInt(actl("renew_before_days"), "提前续期天数"),
    check_interval_hours: positiveInt(actl("check_interval_hours"), "检查间隔"),
  };
  // Token：省略 = 保留；"" = 清除；有值 = 重设。
  const typed = actl("cloudflare_token").value.trim();
  if (acmeSettings?.cloudflare_token_set && actl("clear_token").checked) body.cloudflare_token = "";
  else if (typed) body.cloudflare_token = typed;
  return body;
}

function updateAcmeSettings() {
  if (acmeSettings && !acmeDirty && !acmeSaving) {
    whenChanged(acmeForm, acmeSettings, () => fillAcmeSettings(acmeSettings));
  }
  byID("acme-save-settings").disabled = !acmeToken || acmeSaving || !acmeDirty;
}

acmeForm.addEventListener("input", () => {
  acmeDirty = true;
  setText(byID("acme-settings-error"), "");
  acmeFormState();
  updateAcmeSettings();
});
acmeForm.addEventListener("change", () => {
  acmeDirty = true;
  acmeFormState();
  updateAcmeSettings();
});

acmeForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (acmeSaving) return;
  let body;
  try {
    body = acmeSettingsFromForm();
  } catch (error) {
    setText(byID("acme-settings-error"), error.message);
    return;
  }
  acmeSaving = true;
  ++acmeReadVersion;
  setText(byID("acme-settings-error"), "");
  updateAcmeSettings();
  try {
    const data = await acmeRequest("/api/acme/settings", { method: "PUT", body });
    if (!data?.settings) throw new Error("管理服务没有返回设置。");
    acmeSettings = data.settings;
    acmeDirty = false;
    delete acmeForm.dataset.stamp;
    ++acmeReadVersion;
    acmeSetNotice("ACME 设置已保存。");
  } catch (error) {
    setText(byID("acme-settings-error"), error.message || "保存失败。");
  } finally {
    acmeSaving = false;
    updateAcmeSettings();
    await refreshAcme();
  }
});

/* ---------- 证书卡片 ---------- */

function certExpiry(status) {
  const when = formatTime(status.not_after, certDateFormat);
  if (!when) return "—";
  const days = Math.floor((new Date(status.not_after).valueOf() - Date.now()) / 86400000);
  return when + (days < 0 ? "（已过期）" : days === 0 ? "（今天到期）" : `（剩余 ${days} 天）`);
}

function createAcmeCard(id) {
  const root = element("article", "ddns-card");
  const name = element("h3", "ddns-name");
  const challenge = element("span", "protocol");
  const title = element("div", "ddns-title");
  title.append(name, challenge);
  const phase = element("span", "status");
  const toggle = createButton("", () => acmeAction(id, "toggle"), "rule-switch");
  toggle.setAttribute("role", "switch");
  const state = element("div", "row-state");
  state.append(phase, toggle);
  const head = element("header", "ddns-card-head");
  head.append(title, state);

  const facts = {
    domains: fact("域名"),
    expiry: fact("有效期至"),
    issuer: fact("颁发者"),
    renew: fact("下次续期"),
    attempt: fact("最近尝试"),
    error: fact("最近错误", "error-text"),
  };
  const dl = element("dl", "ddns-facts");
  dl.append(...Object.values(facts).map((item) => item.wrap));

  const run = createButton("", () => acmeAction(id, "run"));
  const logs = createButton("运行日志", (event) => acmeLogs.show(event.currentTarget));
  const edit = createButton("编辑", (event) => showAcmeEditor(acmeEntries.get(id)?.cert, event.currentTarget));
  const remove = createButton("删除", (event) => confirmAcmeDelete(id, event.currentTarget), "danger");
  const actions = element("div", "ddns-actions");
  actions.append(run, logs, edit, remove);

  root.append(head, dl, actions);
  return { root, name, challenge, phase, toggle, facts, run, logs, edit, remove };
}

function updateAcmeCard(card, entry) {
  const { cert } = entry;
  const stat = entry.status ?? {};
  const busy = acmeActive.has(cert.id);
  const domains = cert.domains ?? [];
  const label = domains[0] ? domains[0] + (domains.length > 1 ? ` 等 ${domains.length} 个域名` : "") : "（无域名）";
  setText(card.name, label);
  setText(card.challenge, acmeChallenges[cert.challenge] ?? cert.challenge ?? "");
  card.phase.className = "status " + (cert.enabled ? acmeStateClass[stat.state] ?? "" : "");
  setText(card.phase, cert.enabled ? acmeStates[stat.state] ?? stat.state ?? "待签发" : "已停用");
  card.toggle.setAttribute("aria-label", "启用「" + label + "」");
  card.toggle.setAttribute("aria-checked", String(cert.enabled));
  card.toggle.title = cert.enabled ? "停用证书" : "启用证书";
  card.toggle.disabled = busy || !acmeToken;

  whenChanged(card.facts.domains.dd, domains, (node) => {
    node.replaceChildren(...domains.map((domain) => element("span", "ddns-domain", domain)));
  });
  setText(card.facts.expiry.dd, certExpiry(stat));
  const issuer = stat.issuer ? stat.issuer + (stat.serial ? "（序列号 " + stat.serial + "）" : "") : "—";
  setText(card.facts.issuer.dd, issuer);
  setText(card.facts.renew.dd, formatTime(stat.next_renew, certDateFormat) || "—");
  setText(card.facts.attempt.dd, formatTime(stat.last_attempt) || "—");
  card.facts.error.wrap.hidden = !stat.last_error;
  setText(card.facts.error.dd, stat.last_error ?? "");

  const issuing = stat.state === "issuing";
  setText(card.run, issuing ? "签发中…" : stat.state === "valid" ? "立即续期" : "立即签发");
  card.run.disabled = busy || issuing || !acmeToken;
  card.edit.setAttribute("aria-label", "编辑「" + label + "」");
  card.remove.setAttribute("aria-label", "删除「" + label + "」");
  card.edit.disabled = card.remove.disabled = busy || !acmeToken;
}

function updateAcmeEmpty() {
  const action = byID("acme-empty-action");
  action.hidden = !acmeToken && !acmeOffline;
  if (!acmeToken) {
    setText(byID("acme-empty-title"), acmeOffline ? "暂时无法读取证书" : "正在加载证书");
    setText(byID("acme-empty-description"), acmeOffline ? "管理服务连接中断，页面会自动重试。" : "");
    setText(action, "立即重试");
  } else {
    setText(byID("acme-empty-title"), "还没有自动证书");
    setText(byID("acme-empty-description"), "添加证书后，将通过 ACME 自动签发并续期，站点证书留空时会自动使用。");
    setText(action, "添加证书");
  }
}

function updateAcmeList() {
  for (const [id, card] of acmeCards) {
    if (!acmeEntries.has(id)) {
      card.root.remove();
      acmeCards.delete(id);
    }
  }
  let previous = null;
  for (const [id, entry] of acmeEntries) {
    let card = acmeCards.get(id);
    if (!card) {
      card = createAcmeCard(id);
      acmeCards.set(id, card);
    }
    const expected = previous ? previous.nextElementSibling : acmeList.firstElementChild;
    if (expected !== card.root) acmeList.insertBefore(card.root, expected);
    previous = card.root;
    updateAcmeCard(card, entry);
  }
  byID("acme-new-cert").disabled = !acmeToken;
  byID("acme-empty").hidden = acmeEntries.size !== 0;
  byID("acme-count").hidden = !acmeToken;
  setText(byID("acme-count"), String(acmeEntries.size));
  byID("acme-footer").hidden = !acmeToken;
  setText(byID("acme-summary"), `共 ${acmeEntries.size} 张证书`);
  setText(byID("acme-last-sync"), acmeLastSync ? "已同步 " + acmeLastSync : "");
  if (acmeEntries.size === 0) updateAcmeEmpty();
  byID("acme-save-cert").disabled = !acmeToken || acmeEditorSaving;
  byID("acme-close-editor").disabled = byID("acme-cancel-editor").disabled = acmeEditorSaving;
  updateAcmeSettings();
}

/* ---------- 轮询 ---------- */

async function refreshAcme() {
  if (acmeIsOff()) return;
  const current = ++acmeReadVersion;
  try {
    const data = await acmeRequest("/api/acme");
    if (current !== acmeReadVersion) return;
    if (data?.disabled === true) {
      acmeStopped = true;
      window.EasyUI?.markFeatureOff("acme");
      return;
    }
    if (!data || typeof data.csrf !== "string" || !data.csrf || !Array.isArray(data.certs) || !data.settings) {
      throw new Error("管理服务没有返回 ACME 配置。");
    }
    acmeToken = data.csrf;
    acmeSettings = data.settings;
    acmeEntries = new Map(data.certs.map((view) => [view.cert.id, view]));
    acmeLastSync = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    acmeOffline = false;
    updateAcmeList();
  } catch {
    if (current === acmeReadVersion) {
      acmeOffline = true;
      updateAcmeList();
    }
  }
}

async function pollAcme() {
  if (acmeIsOff()) return;
  if (!document.hidden) {
    await refreshAcme();
    if (acmeIsOff()) return;
    acmeLogs.refresh();
  }
  setTimeout(pollAcme, POLL_MS);
}

/* ---------- 行级操作 ---------- */

async function acmeAction(id, action) {
  const current = acmeEntries.get(id);
  if (!current || acmeActive.has(id)) return;
  acmeActive.add(id);
  ++acmeReadVersion;
  updateAcmeList();
  acmeSetNotice("");
  try {
    if (action === "toggle") {
      const view = await acmeRequest(acmePath(id), { method: "PATCH", body: { enabled: !current.cert.enabled } });
      if (view?.cert) acmeEntries.set(id, view);
      acmeSetNotice(current.cert.enabled ? "已停用证书。" : "已启用证书。");
    } else if (action === "run") {
      const view = await acmeRequest(acmePath(id) + "/run", { method: "POST", timeout: 30000 });
      if (view?.cert) acmeEntries.set(id, view);
      acmeSetNotice("已触发签发 / 续期，请稍候查看状态。");
    } else {
      await acmeRequest(acmePath(id), { method: "DELETE" });
      acmeEntries.delete(id);
      acmeSetNotice("已删除证书。");
      byID("acme-new-cert").focus();
    }
    ++acmeReadVersion;
  } catch (error) {
    acmeSetNotice(error.message || "操作失败。", true);
  } finally {
    acmeActive.delete(id);
    updateAcmeList();
    await refreshAcme();
  }
}

async function confirmAcmeDelete(id, trigger) {
  const entry = acmeEntries.get(id);
  if (!entry) return;
  const ok = await EasyUI.confirm({
    title: "删除证书",
    message: `将删除自动证书「${(entry.cert.domains ?? []).join("、")}」及其已签发的证书文件，此操作无法撤销。`,
    confirmText: "删除证书",
    cancelText: "取消",
    danger: true,
  });
  if (ok) acmeAction(id, "delete");
  else if (trigger?.isConnected) trigger.focus();
}

/* ---------- 运行日志（通用查看器） ---------- */

function createLogViewer({ dialog, path, prefix, fallbackFocus }) {
  const ids = (name) => byID(prefix + "-" + name);
  let trigger = null;
  let events = [];
  let pendingRequest = null;
  let updatedAt = 0;
  let error = "";

  function render() {
    const query = ids("search").value.trim().toLowerCase();
    const level = ids("level").value;
    const filtered = events.filter((event) => (level === "all" || level === event.level)
      && (!query || (String(event.message ?? "") + " " + String(event.kind ?? "")).toLowerCase().includes(query)));
    const statusNode = ids("status");
    statusNode.classList.toggle("error-text", Boolean(error));
    let summary = error;
    if (!summary) {
      if (updatedAt === 0) summary = "正在读取日志…";
      else if (events.length === 0) summary = "暂无运行日志。";
      else if (filtered.length === 0) summary = "没有匹配的日志。";
      else summary = `显示 ${filtered.length} / ${events.length} 条 · 最新在前`;
    }
    setText(statusNode, summary);
    whenChanged(ids("history"), filtered, (node) => {
      node.replaceChildren(...[...filtered].reverse().map((event) => {
        const item = element("li");
        const meta = element("div", "log-meta");
        const badge = element("span", "log-level", logLevels[event.level] ?? "信息");
        badge.dataset.level = event.level;
        meta.append(badge);
        if (event.kind) meta.append(element("span", null, event.kind));
        const when = formatTime(event.at, logDateFormat);
        if (when) {
          const time = element("time", null, when);
          time.dateTime = event.at;
          meta.append(time);
        }
        item.append(meta, element("p", null, event.message ?? ""));
        return item;
      }));
    });
  }

  async function refresh(force = false) {
    if (!dialog.open || pendingRequest || !force && Date.now() - updatedAt < 2000) return;
    const pending = {};
    pendingRequest = pending;
    ids("reload").disabled = true;
    try {
      const result = await request(path);
      if (pendingRequest !== pending) return;
      if (!Array.isArray(result?.events)) throw new Error("管理服务未返回日志。");
      events = result.events;
      error = "";
    } catch (failure) {
      if (pendingRequest === pending) error = failure.message || "日志暂时无法读取。";
    } finally {
      if (pendingRequest === pending) {
        pendingRequest = null;
        updatedAt = Date.now();
        ids("reload").disabled = false;
        render();
      }
    }
  }

  function show(opener) {
    trigger = opener;
    events = [];
    pendingRequest = null;
    updatedAt = 0;
    error = "";
    ids("level").value = "all";
    ids("search").value = "";
    render();
    dialog.showModal();
    ids("title").focus();
    refresh(true);
  }

  for (const name of ["level", "search"]) ids(name).addEventListener("input", render);
  ids("level").addEventListener("change", render);
  ids("reload").addEventListener("click", () => refresh(true));
  ids("close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    pendingRequest = null;
    if (trigger?.isConnected) trigger.focus();
    else fallbackFocus()?.focus();
  });
  return { show, refresh };
}

const acmeLogs = createLogViewer({
  dialog: byID("acme-log-dialog"),
  path: "/api/acme/logs",
  prefix: "acme-log",
  fallbackFocus: () => byID("acme-new-cert"),
});
byID("acme-open-logs").addEventListener("click", (event) => acmeLogs.show(event.currentTarget));

/* ---------- 证书编辑对话框 ---------- */

function acontrol(name) {
  return acmeCertForm.elements.namedItem(name);
}

function hasWildcard(text) {
  return lines(text).some((line) => line.startsWith("*."));
}

function acmeCertState() {
  const wildcard = hasWildcard(acontrol("domains").value);
  const challenge = acontrol("challenge");
  if (wildcard && challenge.value !== "dns-01") challenge.value = "dns-01";
  challenge.disabled = wildcard;
  let help;
  if (wildcard) help = "包含通配符域名，已自动使用 dns-01 验证；需要在 ACME 设置中配置 Cloudflare API Token。";
  else if (challenge.value === "dns-01") help = "dns-01 通过 DNS 解析记录验证域名所有权，无需开放端口；需要在 ACME 设置中配置 Cloudflare API Token。";
  else help = "http-01 需要公网 80 端口可访问，且 Web 反代的 HTTP 监听已开启；不支持通配符域名。";
  setText(byID("acme-challenge-help"), help);
}

function showAcmeEditor(cert, trigger) {
  if (acmeEditorSaving || acmeEditor.open) return;
  acmeEditorTrigger = trigger;
  acmeCertForm.reset();
  acmeEditingID = cert?.id ?? null;
  acmeEditingCert = cert ?? null;
  acontrol("domains").value = (cert?.domains ?? []).join("\n");
  acontrol("challenge").value = cert?.challenge || "http-01";
  acontrol("enabled").checked = cert?.enabled ?? true;
  setText(byID("acme-form-error"), "");
  setText(byID("acme-editor-title"), cert ? "编辑证书" : "添加证书");
  acmeCertState();
  updateAcmeList();
  acmeEditor.showModal();
  acmeEditor.querySelector(".edit-body").scrollTop = 0;
  acontrol("domains").focus();
}

function closeAcmeEditor() {
  acmeEditingID = null;
  acmeEditingCert = null;
  acmeEditor.close();
  setText(byID("acme-form-error"), "");
  if (acmeEditorTrigger?.isConnected && !acmeEditorTrigger.closest("[hidden]")) acmeEditorTrigger.focus();
  else byID("acme-new-cert").focus();
}

function acmeCertFromForm() {
  const domains = lines(acontrol("domains").value);
  if (domains.length === 0) throw new Error("请至少填写一个域名。");
  const bad = domains.find((domain) => !hostPattern.test(domain) || !domain.includes(".") || (domain.includes("*") && !domain.startsWith("*.")));
  if (bad) throw new Error("域名格式不正确：" + bad);
  if (new Set(domains.map((domain) => domain.toLowerCase())).size !== domains.length) throw new Error("域名不能重复。");
  const challenge = hasWildcard(acontrol("domains").value) ? "dns-01" : acontrol("challenge").value;
  const cert = { domains, challenge, enabled: acontrol("enabled").checked };
  if (acmeEditingID !== null) cert.id = acmeEditingID;
  return cert;
}

acmeCertForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (acmeEditorSaving) return;
  let cert;
  try {
    cert = acmeCertFromForm();
  } catch (error) {
    setText(byID("acme-form-error"), error.message);
    return;
  }
  const id = acmeEditingID;
  acmeEditorSaving = true;
  if (id !== null) acmeActive.add(id);
  ++acmeReadVersion;
  updateAcmeList();
  setText(byID("acme-form-error"), "");
  try {
    const view = await acmeRequest(id === null ? "/api/acme/certs" : acmePath(id), {
      method: id === null ? "POST" : "PUT",
      body: cert,
    });
    if (!view?.cert) throw new Error("管理服务没有返回证书。");
    ++acmeReadVersion;
    acmeEntries.set(view.cert.id, view);
    if (id === null) acmeEditorTrigger = byID("acme-new-cert");
    closeAcmeEditor();
    acmeSetNotice(id === null ? "已添加证书。" : "已保存证书。");
  } catch (error) {
    setText(byID("acme-form-error"), error.message || "保存失败。");
  } finally {
    acmeEditorSaving = false;
    if (id !== null) acmeActive.delete(id);
    updateAcmeList();
    await refreshAcme();
  }
});

acmeCertForm.addEventListener("input", acmeCertState);
acmeCertForm.addEventListener("change", acmeCertState);
byID("acme-new-cert").addEventListener("click", (event) => showAcmeEditor(null, event.currentTarget));
byID("acme-cancel-editor").addEventListener("click", closeAcmeEditor);
byID("acme-close-editor").addEventListener("click", closeAcmeEditor);
acmeEditor.addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!acmeEditorSaving) closeAcmeEditor();
});
byID("acme-empty-action").addEventListener("click", (event) => {
  if (!acmeToken) refreshAcme();
  else showAcmeEditor(null, event.currentTarget);
});

// 先等功能开关状态：ACME 关闭时不启动轮询（ui.js 不可用时直接启动）。
(window.EasyUI?.ready ?? Promise.resolve()).then(() => {
  pollAcme();
});
