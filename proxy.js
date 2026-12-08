"use strict";

const byID = (id) => document.getElementById(id);
const list = byID("site-list");
const editor = byID("site-editor");
const form = byID("site-form");
const settingsForm = byID("settings-form");
const notice = byID("notice");
const connection = byID("connection-status");
const logDialog = byID("log-dialog");
const cards = new Map();
const active = new Set();
let noticeTimer = 0;

const POLL_MS = 3000;
const listenerStates = { listening: "监听中", error: "异常" };
const listenerClass = { listening: "reachable", error: "error" };
const logLevels = { info: "信息", success: "成功", warn: "警告", error: "错误" };
const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const logDateFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});

let entries = new Map();
let settings = null;
let status = { listeners: [] };
let token = "";
let editingID = null;
let editingSite = null;
let editorSaving = false;
let editorTrigger = null;
let readVersion = 0;
let lastSync = "";
let offline = false;
let loaded = false;
let settingsDirty = false;
let settingsSaving = false;
let reloading = false;
let logTrigger = null;
let logEvents = [];
let logsRequest = null;
let logsUpdatedAt = 0;
let logsError = "";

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

function setNotice(message, isError = false) {
  clearTimeout(noticeTimer);
  notice.classList.toggle("error-text", isError);
  setText(notice, message);
  if (message && !isError) noticeTimer = setTimeout(() => setText(notice, ""), 5000);
}

function setConnection(failed) {
  offline = failed;
  connection.dataset.state = failed ? "offline" : "live";
  setText(connection, failed ? "连接中断，正在重试" : "实时同步");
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

function sitePath(id) {
  return "/api/proxy/sites/" + encodeURIComponent(id);
}

async function request(path, { method = "GET", body, timeout = 8000, csrf = token } = {}) {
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

/* ---------- 全局设置 ---------- */

function sctl(name) {
  return settingsForm.elements.namedItem(name);
}

function fillSettings(value) {
  sctl("http_listen").value = value.http_listen ?? "";
  sctl("https_listen").value = value.https_listen ?? "";
  sctl("listen_ipv6").checked = Boolean(value.listen_ipv6);
  sctl("redirect_http_to_https").checked = Boolean(value.redirect_http_to_https);
  sctl("default_cert_file").value = value.default_cert_file ?? "";
  sctl("default_key_file").value = value.default_key_file ?? "";
}

function settingsFromForm() {
  const httpListen = sctl("http_listen").value.trim();
  const httpsListen = sctl("https_listen").value.trim();
  const cert = sctl("default_cert_file").value.trim();
  const key = sctl("default_key_file").value.trim();
  for (const [label, addr] of [["HTTP", httpListen], ["HTTPS", httpsListen]]) {
    if (addr && !/^(\[[0-9a-fA-F:.]+\]|[^\s:]*):\d{1,5}$/.test(addr)) {
      throw new Error(label + " 监听地址格式应为 地址:端口，例如 0.0.0.0:80。");
    }
  }
  if (Boolean(cert) !== Boolean(key)) throw new Error("默认证书与私钥文件需同时填写，或同时留空。");
  return {
    http_listen: httpListen,
    https_listen: httpsListen,
    listen_ipv6: sctl("listen_ipv6").checked,
    redirect_http_to_https: sctl("redirect_http_to_https").checked,
    default_cert_file: cert,
    default_key_file: key,
  };
}

function renderListeners() {
  const items = status.listeners ?? [];
  whenChanged(byID("listeners"), items, (node) => {
    if (items.length === 0) {
      const li = element("li", null, "暂无监听。");
      node.replaceChildren(li);
      return;
    }
    node.replaceChildren(...items.map((item) => {
      const li = element("li");
      const badge = element("span", "status " + (listenerClass[item.state] ?? ""), listenerStates[item.state] ?? item.state ?? "");
      li.append(
        element("span", "protocol", String(item.name ?? "").toUpperCase()),
        element("span", "mono", (item.addr ?? "") + (item.network ? " · " + item.network : "")),
        badge,
      );
      if (item.state === "error" && item.error) li.append(element("p", "listener-error error-text", item.error));
      return li;
    }));
  });
}

function updateSettings() {
  if (settings && !settingsDirty && !settingsSaving) {
    whenChanged(settingsForm, settings, () => fillSettings(settings));
  }
  renderListeners();
  byID("save-settings").disabled = !token || settingsSaving || !settingsDirty;
  byID("reload-proxy").disabled = !token || reloading || settingsSaving;
}

settingsForm.addEventListener("input", () => {
  settingsDirty = true;
  setText(byID("settings-error"), "");
  updateSettings();
});
settingsForm.addEventListener("change", () => {
  settingsDirty = true;
  updateSettings();
});

settingsForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (settingsSaving) return;
  let body;
  try {
    body = settingsFromForm();
  } catch (error) {
    setText(byID("settings-error"), error.message);
    return;
  }
  settingsSaving = true;
  ++readVersion;
  setText(byID("settings-error"), "");
  updateSettings();
  try {
    const data = await request("/api/proxy/settings", { method: "PUT", body });
    if (!data?.settings) throw new Error("管理服务没有返回设置。");
    settings = data.settings;
    if (data.status) status = data.status;
    settingsDirty = false;
    delete settingsForm.dataset.stamp;
    ++readVersion;
    const failed = (status.listeners ?? []).some((item) => item.state === "error");
    setNotice(failed ? "设置已保存，但部分监听启动失败，请查看监听状态。" : "设置已保存。", failed);
  } catch (error) {
    setText(byID("settings-error"), error.message || "保存失败。");
  } finally {
    settingsSaving = false;
    updateSettings();
    await refresh();
  }
});

byID("reload-proxy").addEventListener("click", async () => {
  if (reloading) return;
  reloading = true;
  ++readVersion;
  updateSettings();
  try {
    const data = await request("/api/proxy/reload", { method: "POST" });
    if (data?.status) status = data.status;
    ++readVersion;
    setNotice("已重试监听并重载证书。");
  } catch (error) {
    setNotice(error.message || "重载失败。", true);
  } finally {
    reloading = false;
    updateSettings();
    await refresh();
  }
});

/* ---------- 站点卡片 ---------- */

function fact(label, className) {
  const wrap = element("div", "ddns-fact");
  const dd = element("dd", className);
  wrap.append(element("dt", null, label), dd);
  return { wrap, dd };
}

function createCard(id) {
  const root = element("article", "ddns-card");
  const name = element("h3", "ddns-name");
  const scheme = element("span", "protocol");
  const title = element("div", "ddns-title");
  title.append(name, scheme);
  const phase = element("span", "status");
  const toggle = createButton("", () => runAction(id, "toggle"), "rule-switch");
  toggle.setAttribute("role", "switch");
  const state = element("div", "row-state");
  state.append(phase, toggle);
  const head = element("header", "ddns-card-head");
  head.append(title, state);

  const facts = {
    hosts: fact("域名"),
    upstream: fact("上游", "mono"),
    access: fact("访问控制"),
    cert: fact("证书"),
    traffic: fact("请求 / 错误"),
    accessed: fact("最近访问"),
    error: fact("最近错误", "error-text"),
  };
  const dl = element("dl", "ddns-facts");
  dl.append(...Object.values(facts).map((item) => item.wrap));

  const logs = createButton("运行日志", (event) => showLogs(event.currentTarget));
  const edit = createButton("编辑", (event) => showEditor(entries.get(id)?.site, event.currentTarget));
  const remove = createButton("删除", (event) => confirmDelete(id, event.currentTarget), "danger");
  const actions = element("div", "ddns-actions");
  actions.append(logs, edit, remove);

  root.append(head, dl, actions);
  return { root, name, scheme, phase, toggle, facts, logs, edit, remove };
}

function accessSummary(site) {
  const access = site.access ?? {};
  const parts = [];
  const allow = access.allow_cidrs?.length ?? 0;
  const deny = access.deny_cidrs?.length ?? 0;
  parts.push(allow ? "白名单 " + allow + " 条" : "无白名单");
  parts.push(deny ? "黑名单 " + deny + " 条" : "无黑名单");
  parts.push(access.basic_auth ? "Basic Auth 已启用" : "无认证");
  return parts.join(" · ");
}

function updateCard(card, entry) {
  const { site } = entry;
  const stat = entry.status ?? {};
  const busy = active.has(site.id);
  setText(card.name, site.name);
  setText(card.scheme, String(site.upstream ?? "").startsWith("https:") ? "HTTPS 上游" : "HTTP 上游");
  card.phase.className = "status " + (site.enabled ? "reachable" : "");
  setText(card.phase, site.enabled ? "已启用" : "已停用");
  card.toggle.setAttribute("aria-label", "启用「" + site.name + "」");
  card.toggle.setAttribute("aria-checked", String(site.enabled));
  card.toggle.title = site.enabled ? "停用站点" : "启用站点";
  card.toggle.disabled = busy || !token;

  const prefix = site.path_prefix || "";
  whenChanged(card.facts.hosts.dd, [site.hosts, prefix], (node) => {
    node.replaceChildren(...(site.hosts ?? []).map((host) => element("span", "ddns-domain", host + prefix)));
  });
  const upstream = (site.upstream ?? "") + (site.upstream_insecure_skip_verify ? "（跳过证书校验）" : "");
  setText(card.facts.upstream.dd, upstream);
  setText(card.facts.access.dd, accessSummary(site));
  setText(card.facts.cert.dd, site.tls?.cert_file ? "站点证书" : "默认 / 自动证书");
  setText(card.facts.traffic.dd, (stat.requests ?? 0) + " / " + (stat.errors ?? 0));
  setText(card.facts.accessed.dd, formatTime(stat.last_access_at) || "—");
  const lastError = stat.last_error ? (formatTime(stat.last_error_at) ? formatTime(stat.last_error_at) + " · " : "") + stat.last_error : "";
  card.facts.error.wrap.hidden = !lastError;
  setText(card.facts.error.dd, lastError);

  card.logs.setAttribute("aria-label", "查看运行日志");
  card.edit.setAttribute("aria-label", "编辑「" + site.name + "」");
  card.remove.setAttribute("aria-label", "删除「" + site.name + "」");
  card.edit.disabled = card.remove.disabled = busy || !token;
}

function updateList() {
  for (const [id, card] of cards) {
    if (!entries.has(id)) {
      card.root.remove();
      cards.delete(id);
    }
  }
  let previous = null;
  for (const [id, entry] of entries) {
    let card = cards.get(id);
    if (!card) {
      card = createCard(id);
      cards.set(id, card);
    }
    const expected = previous ? previous.nextElementSibling : list.firstElementChild;
    if (expected !== card.root) list.insertBefore(card.root, expected);
    previous = card.root;
    updateCard(card, entry);
  }
  byID("new-site").disabled = !token;
  byID("empty-sites").hidden = entries.size !== 0;
  byID("site-count").hidden = !token;
  setText(byID("site-count"), String(entries.size));
  byID("list-footer").hidden = !token;
  setText(byID("list-summary"), `共 ${entries.size} 个站点`);
  setText(byID("last-sync"), lastSync ? "已同步 " + lastSync : "");
  if (entries.size === 0) updateEmpty();
  byID("save-site").disabled = !token || editorSaving;
  byID("close-editor").disabled = byID("cancel-editor").disabled = editorSaving;
  updateSettings();
}

function updateEmpty() {
  const action = byID("empty-action");
  action.hidden = !token && !offline;
  if (!token) {
    setText(byID("empty-title"), offline ? "暂时无法读取站点" : "正在加载站点");
    setText(byID("empty-description"), offline ? "管理服务连接中断，页面会自动重试。" : "");
    setText(action, "立即重试");
  } else {
    setText(byID("empty-title"), "还没有反代站点");
    setText(byID("empty-description"), "添加站点后，按域名与路径把请求转发到内网服务。");
    setText(action, "添加站点");
  }
}

/* ---------- 轮询 ---------- */

async function refresh() {
  const current = ++readVersion;
  try {
    const data = await request("/api/proxy");
    if (current !== readVersion) return;
    if (data?.disabled === true) {
      window.EasyUI?.markFeatureOff();
      return;
    }
    if (!data || typeof data.csrf !== "string" || !data.csrf || !Array.isArray(data.sites) || !data.settings) {
      throw new Error("管理服务没有返回反代配置。");
    }
    token = data.csrf;
    settings = data.settings;
    status = data.status ?? { listeners: [] };
    entries = new Map(data.sites.map((view) => [view.site.id, view]));
    lastSync = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    loaded = true;
    setConnection(false);
    updateList();
  } catch {
    if (current === readVersion) {
      setConnection(true);
      updateList();
    }
  }
}

async function poll() {
  if (!document.hidden) {
    await refresh();
    if (window.EasyUI?.featureOff) return;
    refreshLogs();
  }
  setTimeout(poll, POLL_MS);
}

/* ---------- 行级操作 ---------- */

async function runAction(id, action) {
  const current = entries.get(id);
  if (!current || active.has(id)) return;
  active.add(id);
  ++readVersion;
  updateList();
  setNotice("");
  try {
    if (action === "toggle") {
      const view = await request(sitePath(id), { method: "PATCH", body: { enabled: !current.site.enabled } });
      if (view?.site) entries.set(id, view);
      setNotice(current.site.enabled ? "已停用站点。" : "已启用站点。");
    } else {
      await request(sitePath(id), { method: "DELETE" });
      entries.delete(id);
      setNotice("已删除站点。");
      byID("new-site").focus();
    }
    ++readVersion;
  } catch (error) {
    setNotice(error.message || "操作失败。", true);
  } finally {
    active.delete(id);
    updateList();
    await refresh();
  }
}

async function confirmDelete(id, trigger) {
  const entry = entries.get(id);
  if (!entry) return;
  const ok = await EasyUI.confirm({
    title: "删除站点",
    message: `将删除反代站点「${entry.site.name}」，此操作无法撤销。`,
    confirmText: "删除站点",
    cancelText: "取消",
    danger: true,
  });
  if (ok) runAction(id, "delete");
  else if (trigger?.isConnected) trigger.focus();
}

/* ---------- 运行日志 ---------- */

function showLogs(trigger) {
  logTrigger = trigger;
  logEvents = [];
  logsRequest = null;
  logsUpdatedAt = 0;
  logsError = "";
  byID("log-level").value = "all";
  byID("log-search").value = "";
  renderLogs();
  logDialog.showModal();
  byID("log-title").focus();
  refreshLogs(true);
}

function renderLogs() {
  const query = byID("log-search").value.trim().toLowerCase();
  const level = byID("log-level").value;
  const filtered = logEvents.filter((event) => (level === "all" || level === event.level)
    && (!query || (String(event.message ?? "") + " " + String(event.kind ?? "")).toLowerCase().includes(query)));
  const statusNode = byID("log-status");
  statusNode.classList.toggle("error-text", Boolean(logsError));
  let summary = logsError;
  if (!summary) {
    if (logsUpdatedAt === 0) summary = "正在读取日志…";
    else if (logEvents.length === 0) summary = "暂无运行日志。";
    else if (filtered.length === 0) summary = "没有匹配的日志。";
    else summary = `显示 ${filtered.length} / ${logEvents.length} 条 · 最新在前`;
  }
  setText(statusNode, summary);
  whenChanged(byID("log-history"), filtered, (node) => {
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

async function refreshLogs(force = false) {
  if (!logDialog.open || logsRequest || !force && Date.now() - logsUpdatedAt < 2000) return;
  const pending = {};
  logsRequest = pending;
  byID("reload-logs").disabled = true;
  try {
    const result = await request("/api/proxy/logs");
    if (logsRequest !== pending) return;
    if (!Array.isArray(result?.events)) throw new Error("管理服务未返回日志。");
    logEvents = result.events;
    logsError = "";
  } catch (error) {
    if (logsRequest === pending) logsError = error.message || "日志暂时无法读取。";
  } finally {
    if (logsRequest === pending) {
      logsRequest = null;
      logsUpdatedAt = Date.now();
      byID("reload-logs").disabled = false;
      renderLogs();
    }
  }
}

for (const id of ["log-level", "log-search"]) byID(id).addEventListener("input", renderLogs);
byID("log-level").addEventListener("change", renderLogs);
byID("reload-logs").addEventListener("click", () => refreshLogs(true));
byID("close-logs").addEventListener("click", () => logDialog.close());
byID("open-logs").addEventListener("click", (event) => showLogs(event.currentTarget));
logDialog.addEventListener("close", () => {
  logsRequest = null;
  if (logTrigger?.isConnected) logTrigger.focus();
  else byID("new-site").focus();
});

/* ---------- 编辑对话框 ---------- */

function control(name) {
  return form.elements.namedItem(name);
}

function lines(text) {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function headersToText(map) {
  return Object.entries(map ?? {}).map(([k, v]) => k + ": " + v).join("\n");
}

function formState() {
  const auth = control("auth_enabled").checked;
  byID("auth-fields").hidden = !auth;
  control("auth_username").disabled = control("auth_password").disabled = !auth;
  byID("skip-verify-warn").hidden = !control("upstream_insecure_skip_verify").checked;
  const hadAuth = Boolean(editingSite?.access?.basic_auth?.password_set);
  control("auth_password").placeholder = hadAuth ? "已设置，留空保留" : "";
}

function populateEditor(site) {
  const access = site?.access ?? {};
  control("name").value = site?.name ?? "";
  control("enabled").checked = site?.enabled ?? true;
  control("hosts").value = (site?.hosts ?? []).join("\n");
  control("path_prefix").value = site?.path_prefix ?? "";
  control("upstream").value = site?.upstream ?? "";
  control("upstream_insecure_skip_verify").checked = Boolean(site?.upstream_insecure_skip_verify);
  control("strip_prefix").checked = Boolean(site?.strip_prefix);
  control("preserve_host").checked = Boolean(site?.preserve_host);
  control("allow_cidrs").value = (access.allow_cidrs ?? []).join("\n");
  control("deny_cidrs").value = (access.deny_cidrs ?? []).join("\n");
  control("auth_enabled").checked = Boolean(access.basic_auth);
  control("auth_username").value = access.basic_auth?.username ?? "";
  control("auth_password").value = "";
  control("request_headers").value = headersToText(site?.request_headers);
  control("response_headers").value = headersToText(site?.response_headers);
  control("cert_file").value = site?.tls?.cert_file ?? "";
  control("key_file").value = site?.tls?.key_file ?? "";
}

function showEditor(site, trigger) {
  if (editorSaving || editor.open) return;
  editorTrigger = trigger;
  form.reset();
  editingID = site?.id ?? null;
  editingSite = site ?? null;
  populateEditor(site);
  setText(byID("form-error"), "");
  setText(byID("editor-title"), site ? "编辑站点" : "添加站点");
  formState();
  updateList();
  editor.showModal();
  editor.querySelector(".edit-body").scrollTop = 0;
  control("name").focus();
}

function closeEditor() {
  editingID = null;
  editingSite = null;
  editor.close();
  setText(byID("form-error"), "");
  if (editorTrigger?.isConnected && !editorTrigger.closest("[hidden]")) editorTrigger.focus();
  else byID("new-site").focus();
}

function parseHeaders(text, label) {
  const headers = {};
  const names = new Set();
  for (const line of lines(text)) {
    const separator = line.indexOf(":");
    const name = line.slice(0, separator).trim();
    if (separator < 1 || !name || /\s/.test(name)) throw new Error(label + "格式应为「名称: 值」，每行一项。");
    if (names.has(name.toLowerCase())) throw new Error(label + "名称不能重复：" + name);
    names.add(name.toLowerCase());
    headers[name] = line.slice(separator + 1).trim();
  }
  return headers;
}

function httpURL(value) {
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") && Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

const hostPattern = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
const cidrPattern = /^([0-9a-f:.]+)\/(\d{1,3})$/i;

function checkCIDRs(items, label) {
  for (const item of items) {
    const match = cidrPattern.exec(item);
    if (!match || (match[1].includes(":") ? Number(match[2]) > 128 : Number(match[2]) > 32)) {
      throw new Error(label + "格式不正确：" + item + "（应为如 192.168.1.0/24）。");
    }
  }
}

function siteFromForm() {
  const name = control("name").value.trim();
  if (!name) throw new Error("请输入站点名称。");
  const hosts = lines(control("hosts").value);
  if (hosts.length === 0) throw new Error("请至少填写一个域名。");
  const bad = hosts.find((host) => !hostPattern.test(host));
  if (bad) throw new Error("域名格式不正确：" + bad);
  if (new Set(hosts.map((host) => host.toLowerCase())).size !== hosts.length) throw new Error("域名不能重复。");
  const prefix = control("path_prefix").value.trim();
  if (prefix && !prefix.startsWith("/")) throw new Error("路径前缀须以 / 开头。");
  const upstream = control("upstream").value.trim();
  if (!upstream) throw new Error("请输入上游地址。");
  if (!httpURL(upstream)) throw new Error("上游地址须为有效的 http(s) URL。");

  const allow = lines(control("allow_cidrs").value);
  const deny = lines(control("deny_cidrs").value);
  checkCIDRs(allow, "白名单");
  checkCIDRs(deny, "黑名单");

  let basicAuth = null;
  if (control("auth_enabled").checked) {
    const username = control("auth_username").value.trim();
    if (!username) throw new Error("请填写 Basic Auth 用户名。");
    if (username.includes(":")) throw new Error("Basic Auth 用户名不能包含冒号。");
    const password = control("auth_password").value;
    const hadPassword = Boolean(editingSite?.access?.basic_auth?.password_set);
    if (!password && !hadPassword) throw new Error("请设置 Basic Auth 密码。");
    basicAuth = { username };
    if (password) basicAuth.password = password; // 省略 = 保留旧密码
  }

  const cert = control("cert_file").value.trim();
  const key = control("key_file").value.trim();
  if (Boolean(cert) !== Boolean(key)) throw new Error("站点证书与私钥文件需同时填写，或同时留空。");

  const site = {
    name,
    enabled: control("enabled").checked,
    hosts,
    path_prefix: prefix,
    upstream,
    upstream_insecure_skip_verify: control("upstream_insecure_skip_verify").checked,
    strip_prefix: control("strip_prefix").checked,
    preserve_host: control("preserve_host").checked,
    request_headers: parseHeaders(control("request_headers").value, "请求头"),
    response_headers: parseHeaders(control("response_headers").value, "响应头"),
    tls: { cert_file: cert, key_file: key },
    access: { allow_cidrs: allow, deny_cidrs: deny, basic_auth: basicAuth },
  };
  if (editingID !== null) site.id = editingID;
  return site;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (editorSaving) return;
  let site;
  try {
    site = siteFromForm();
  } catch (error) {
    setText(byID("form-error"), error.message);
    return;
  }
  const id = editingID;
  editorSaving = true;
  if (id !== null) active.add(id);
  ++readVersion;
  updateList();
  setText(byID("form-error"), "");
  try {
    const view = await request(id === null ? "/api/proxy/sites" : sitePath(id), {
      method: id === null ? "POST" : "PUT",
      body: site,
    });
    if (!view?.site) throw new Error("管理服务没有返回站点。");
    ++readVersion;
    entries.set(view.site.id, view);
    if (id === null) editorTrigger = byID("new-site");
    closeEditor();
    setNotice(id === null ? "已添加站点。" : "已保存站点。");
  } catch (error) {
    setText(byID("form-error"), error.message || "保存失败。");
  } finally {
    editorSaving = false;
    if (id !== null) active.delete(id);
    updateList();
    await refresh();
  }
});

form.addEventListener("change", formState);
byID("new-site").addEventListener("click", (event) => showEditor(null, event.currentTarget));
byID("cancel-editor").addEventListener("click", closeEditor);
byID("close-editor").addEventListener("click", closeEditor);
editor.addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!editorSaving) closeEditor();
});
byID("empty-action").addEventListener("click", (event) => {
  if (!token) refresh();
  else showEditor(null, event.currentTarget);
});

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

// 先等功能开关状态：各功能关闭时不启动对应轮询（ui.js 不可用时直接启动）。
(window.EasyUI?.ready ?? Promise.resolve()).then(() => {
  if (!window.EasyUI?.featureOff) {
    poll();
    pollAcme();
  }
});
