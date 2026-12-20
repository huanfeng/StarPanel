"use strict";

const byID = (id) => document.getElementById(id);
const list = byID("rules-list");
const editor = byID("rule-editor");
const form = byID("rule-form");
const save = byID("save-rule");
const connection = byID("connection-status");
const details = byID("rule-details");
const deletion = byID("delete-dialog");
const search = byID("rule-search");
const stateFilter = byID("state-filter");
const overviewButtons = [...document.querySelectorAll("[data-overview]")];
// 页面类型由 <body data-mode="stun|forward"> 决定：本页只管理这一类规则。
const pageMode = document.body.dataset.mode === "forward" ? "forward" : "stun";
const isForward = pageMode === "forward";
const pageText = isForward
  ? { noun: "转发规则", emptyHint: "添加端口转发规则，把本机端口转发到内网目标。", tab: "网络", tls: "HTTPS 证书" }
  : { noun: "穿透规则", emptyHint: "添加 STUN 穿透规则，获取公网映射并检测连通性。", tab: "网络与验证", tls: "HTTPS 与公网验证" };
const editorTabs = [...document.querySelectorAll("[data-editor-pane]")];
// 穿透页的编辑框分简易和高级两种模式，并把监听地址拆成可选的 IP 和端口；转发页没有这些元素。
const modeButtons = [...document.querySelectorAll("[data-editor-mode]")];
const listenIP = byID("listen-ip") ?? null;
const listenPort = byID("listen-port") ?? null;
const EDITOR_MODE_KEY = "starpanel.editor-mode";
const detailTabs = [...document.querySelectorAll("[data-detail-pane]")];
const rows = new Map();
const active = new Set();
const labels = {
  disabled: "已停用",
  starting: "正在启动",
  observed: "已发现映射",
  reachable: "公网连通",
  error: "异常",
};
const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const logDateFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
  fractionalSecondDigits: 3, hourCycle: "h23",
});
const logLevels = { info: "信息", success: "成功", warn: "警告", error: "错误" };
const logKinds = {
  lifecycle: "规则状态", probe: "连接检测", mapping: "公网映射", verification: "公网验证",
  webhook: "Webhook", forwarding: "转发", gateway: "网关", script: "脚本",
};
const textFields = [
  "name", "mode", "protocol", "listen", "interface", "target", "keepalive_url",
  "natpmp_gateway", "upnp_gateway", "tls_cert", "tls_key", "verify_url", "public_host", "webhook_url",
];

let entries = new Map();
let globalWebhook = {};
let token = "";
let editingID = null;
let editorSaving = false;
let editorPane = "basic";
let editorMode = "advanced";
let editorSession = 0;
let webhookRevision = 0;
let sendingTest = false;
let showingInvalidField = false;
let readVersion = 0;
let interfaceOptions = "";
let selectedID = null;
let detailTrigger = null;
let detailPane = "overview";
let logEvents = [];
let logsRequest = null;
let logsUpdatedAt = 0;
let logsError = "";
let editorTrigger = null;
let lastSync = "";
let offline = false;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

// 操作结果统一用 toast（ui.js）提示，不在页面里插入提示元素。
function setNotice(message, isError = false) {
  if (message) window.EasyUI?.toast(message, { type: isError ? "error" : "success" });
}

function setConnection(failed) {
  offline = failed;
  connection.dataset.state = failed ? "offline" : "live";
  setText(connection, failed ? "连接中断，正在重试" : "实时同步");
}

function formatTime(value) {
  if (!value || value.startsWith("0001-")) return "";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "" : dateFormat.format(date);
}

function externalHTTPS(value) {
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && url.hostname && !url.username && !url.password) return url;
  } catch {
    return null;
  }
  return null;
}

// 自定义 Webhook 地址：家用内网接口常用 HTTP，因此 HTTP 也放行，并在界面提示明文风险。
function webhookEndpoint(value) {
  try {
    const url = new URL(value);
    if ((url.protocol === "https:" || url.protocol === "http:") && url.hostname && !url.username && !url.password) return url;
  } catch {
    return null;
  }
  return null;
}

function createButton(label, action, className) {
  const button = element("button", className, label);
  button.type = "button";
  button.addEventListener("click", action);
  return button;
}

// 流量与连接：收 = 从公网客户端收到并转给目标，发 = 从目标送回客户端。
function formatBytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = Number(value) || 0;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return (unit === 0 ? size : size.toFixed(size < 10 ? 2 : 1)) + " " + units[unit];
}

function trafficText(entry) {
  const t = entry.traffic;
  if (!t || (!t.total && !t.bytes_in && !t.bytes_out)) return entry.rule.bind_only ? "" : "暂无转发流量";
  const unit = entry.rule.protocol === "udp" ? "会话" : "连接";
  return `收 ${formatBytes(t.bytes_in)} · 发 ${formatBytes(t.bytes_out)} · ${unit} ${t.active ?? 0}（累计 ${t.total ?? 0}）`;
}

function createRuleRow(id) {
  const row = element("tr");
  const name = createButton("", (event) => showDetails(id, event.currentTarget), "rule-name");
  const kind = element("span");
  const protocol = element("span", "protocol");
  const phase = element("span", "status");
  const enabled = createButton("", () => runAction(id, "toggle"), "rule-switch");
  enabled.setAttribute("role", "switch");
  const state = element("span", "row-state");
  state.append(phase, enabled);
  const local = element("span", "mono");
  const target = element("span", "endpoint-secondary mono");
  const mapped = element("span", "mono");
  const usage = element("span", "endpoint-secondary traffic-line");
  const date = element("time", "date-cell");
  const open = createButton("详情", (event) => showDetails(id, event.currentTarget), "row-details");
  const check = createButton("检测", () => runAction(id, "check"), "row-check");
  const actions = element("span", "row-actions");
  actions.append(check, open);
  const type = element("span", "rule-type");
  type.append(kind, protocol);
  const groups = [[name, type], [state], [local, target, usage]];
  if (!isForward) groups.push([mapped]);
  groups.push([date], [actions]);
  for (const children of groups) row.insertCell().append(...children);
  row.cells[2].dataset.caption = "本地监听 / 目标";
  if (!isForward) row.cells[3].dataset.caption = "公网映射";
  return { row, name, kind, protocol, phase, enabled, local, target, mapped, usage, date, open, check };
}

function fields(node, values) {
  const children = [];
  for (const [label, value] of values) {
    if (!value) continue;
    const item = element("dd");
    if (Array.isArray(value)) item.append(...value);
    else if (value instanceof Node) item.append(value);
    else item.textContent = value;
    if (label === "错误") item.classList.add("error-text");
    children.push(element("dt", null, label), item);
  }
  node.replaceChildren(...children);
}

function phaseOf({ rule, status = {} }) {
  return Object.hasOwn(labels, status.phase) ? status.phase : (rule.enabled ? "starting" : "disabled");
}

function renderPhase(node, entry) {
  const phase = phaseOf(entry);
  node.className = "status " + phase;
  setText(node, entry.rule.mode === "forward" && phase === "reachable" ? "本地监听正常" : labels[phase]);
}

function kindOf(rule) {
  return rule.mode === "forward" ? "端口转发" : "STUN 穿透";
}

function updateRow(row, entry) {
  const { rule, status = {} } = entry;
  setText(row.name, rule.name);
  row.open.setAttribute("aria-label", "查看「" + rule.name + "」详情");
  row.check.setAttribute("aria-label", "立即检测「" + rule.name + "」");
  row.check.disabled = !rule.enabled || active.has(rule.id);
  row.enabled.setAttribute("aria-label", "启用「" + rule.name + "」");
  row.enabled.setAttribute("aria-checked", String(rule.enabled));
  row.enabled.title = rule.enabled ? "停用规则" : "启用规则";
  row.enabled.disabled = active.has(rule.id);
  setText(row.kind, kindOf(rule));
  setText(row.protocol, rule.protocol.toUpperCase());
  row.protocol.classList.toggle("udp", rule.protocol === "udp");
  renderPhase(row.phase, entry);
  setText(row.local, status.local || listenLabel(rule.listen));
  setText(row.target, rule.bind_only ? (rule.upnp && rule.target ? "路由器转发 → " + rule.target : "由路由器转发") : rule.target);
  setText(row.mapped, status.mapped || "—");
  setText(row.usage, trafficText(entry));
  setText(row.date, formatTime(status.checked_at) || "—");
  row.date.dateTime = status.checked_at || "";
}

function matchesState(entry, state) {
  const phase = phaseOf(entry);
  switch (state) {
    case "all": return true;
    case "enabled": return entry.rule.enabled;
    case "public": return phase === "reachable" && entry.rule.mode === "stun";
    case "local": return phase === "reachable" && entry.rule.mode === "forward";
    default: return phase === state;
  }
}

function updateList() {
  const query = search.value.trim().toLowerCase();
  const state = stateFilter.value;
  const counts = { total: 0, enabled: 0, live: 0, error: 0 };
  let visible = 0;
  for (const [id, item] of rows) {
    if (entries.get(id)?.rule.mode !== pageMode) {
      item.row.remove();
      rows.delete(id);
    }
  }
  for (const [id, entry] of entries) {
    if (entry.rule.mode !== pageMode) continue;
    if (!rows.has(id)) {
      const item = createRuleRow(id);
      rows.set(id, item);
      list.append(item.row);
    }
    counts.total++;
    for (const metric of ["enabled", "live", "error"]) {
      if (matchesState(entry, metric === "live" ? (isForward ? "local" : "public") : metric)) counts[metric]++;
    }
    const { rule, status = {} } = entry;
    const match = matchesState(entry, state) &&
      (!query || [rule.name, rule.listen, rule.target, status.local, status.mapped].some(value => value?.toLowerCase().includes(query)));
    const row = rows.get(id);
    row.row.hidden = !match;
    if (match) {
      visible++;
      updateRow(row, entry);
    }
  }
  for (const button of overviewButtons) {
    button.disabled = !token;
    button.setAttribute("aria-pressed", String(button.dataset.overview === state));
  }
  search.disabled = stateFilter.disabled = byID("new-rule").disabled = !token;
  byID("empty-rules").hidden = visible !== 0;
  byID("filtered-count").hidden = !token;
  setText(byID("filtered-count"), String(visible));
  byID("list-footer").hidden = !token;
  setText(byID("list-summary"), `显示 ${visible} 条 · 共 ${counts.total} 条`);
  setText(byID("last-sync"), lastSync ? "已同步 " + lastSync : "");
  if (!visible) updateEmpty();
  save.disabled = !token || editorSaving || editingID !== null && active.has(editingID);
  byID("close-editor").disabled = byID("cancel-editor").disabled = editorSaving;
  updateTestButton();
  if (details.open) updateDetails();
}

function ownCount() {
  return [...entries.values()].filter((entry) => entry.rule.mode === pageMode).length;
}

function updateEmpty() {
  const action = byID("empty-action");
  action.hidden = !token && !offline;
  const total = ownCount();
  action.classList.toggle("primary", Boolean(token) && total === 0);
  if (!token) {
    setText(byID("empty-title"), offline ? "暂时无法读取规则" : "正在加载规则");
    setText(byID("empty-description"), offline ? "管理服务连接中断，页面会自动重试。" : "");
    setText(action, "立即重试");
  } else if (total === 0) {
    setText(byID("empty-title"), "还没有" + pageText.noun);
    setText(byID("empty-description"), pageText.emptyHint);
    setText(action, "添加" + pageText.noun);
  } else {
    setText(byID("empty-title"), "没有符合条件的规则");
    setText(byID("empty-description"), "试试其他关键词或清除当前筛选。");
    setText(action, "清除筛选");
  }
}

function showDetails(id, trigger) {
  if (!entries.has(id)) return;
  selectedID = id;
  detailTrigger = trigger;
  logEvents = [];
  logsRequest = null;
  logsUpdatedAt = 0;
  logsError = "";
  byID("log-level").value = byID("log-kind").value = "all";
  byID("log-search").value = "";
  showDetailPane("overview");
  updateDetails();
  details.showModal();
  setNotice("");
  byID("detail-title").focus();
}

function showDetailPane(pane) {
  detailPane = pane;
  byID("detail-overview").hidden = pane !== "overview";
  byID("detail-logs").hidden = pane !== "logs";
  for (const tab of detailTabs) tab.setAttribute("aria-pressed", String(tab.dataset.detailPane === pane));
  if (pane === "logs") {
    renderLogs();
    refreshLogs(true);
  }
}

function renderLogs() {
  const query = byID("log-search").value.trim().toLowerCase();
  const level = byID("log-level").value;
  const kind = byID("log-kind").value;
  const filtered = logEvents.filter((event) => (level === "all" || level === event.level)
    && (kind === "all" || kind === event.kind)
    && (!query || event.message.toLowerCase().includes(query)));
  const status = byID("log-status");
  status.classList.toggle("error-text", Boolean(logsError));
  let summary = logsError;
  if (!summary) {
    if (logsUpdatedAt === 0) summary = "正在读取日志…";
    else if (logEvents.length === 0) summary = "暂无运行日志。";
    else if (filtered.length === 0) summary = "没有匹配的日志。";
    else summary = `显示 ${filtered.length} / ${logEvents.length} 条 · 最新在前`;
  }
  setText(status, summary);
  whenChanged(byID("detail-history"), filtered, (node) => {
    const items = filtered.reverse().map((event) => {
      const item = element("li");
      const meta = element("div", "log-meta");
      const badge = element("span", "log-level", logLevels[event.level] ?? "信息");
      badge.dataset.level = event.level;
      const when = event.at ?? event.time;
      const date = new Date(when);
      const time = element("time", null, Number.isNaN(date.valueOf()) ? "" : logDateFormat.format(date));
      if (when) time.dateTime = when;
      meta.append(badge, element("span", null, logKinds[event.kind] ?? event.kind), time);
      item.append(meta, element("p", null, event.message));
      return item;
    });
    node.replaceChildren(...items);
  });
}

async function refreshLogs(force = false) {
  if (!details.open || detailPane !== "logs" || logsRequest || !force && Date.now() - logsUpdatedAt < 2000) return;
  const pending = {};
  logsRequest = pending;
  byID("reload-logs").disabled = true;
  try {
    const result = await request(rulePath(selectedID) + "/logs");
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

function copyable(label, value) {
  if (!value) return "—";
  const copy = createButton("复制", async () => {
    try {
      await navigator.clipboard.writeText(value);
      setNotice("已复制" + label + "。");
    } catch {
      setNotice("无法写入剪贴板，可选中地址手动复制。", true);
    }
  }, "copy-button");
  copy.setAttribute("aria-label", "复制" + label);
  return [element("code", "mono", value), copy];
}

function whenChanged(node, fields, render) {
  const stamp = JSON.stringify(fields);
  if (node.dataset.stamp !== stamp) {
    node.dataset.stamp = stamp;
    render(node);
  }
}

function updateDetails() {
  const entry = entries.get(selectedID);
  if (!entry) {
    details.close();
    return;
  }
  const { rule, status = {} } = entry;
  setText(byID("detail-title"), rule.name);
  renderPhase(byID("detail-state"), entry);
  setText(byID("detail-kind"), kindOf(rule) + " · IPv4 " + rule.protocol.toUpperCase());
  setText(byID("toggle-rule"), rule.enabled ? "停用" : "启用");
  const blocked = !token || active.has(selectedID) || deletion.open;
  for (const id of ["edit-rule", "toggle-rule", "delete-rule"]) byID(id).disabled = blocked;
  byID("check-rule").disabled = blocked || !rule.enabled;
  const local = status.local || listenLabel(rule.listen);
  const address = externalHTTPS(status.https_url);
  whenChanged(byID("detail-addresses"), [rule.id, local, status.mapped, rule.mode, rule.bind_only, rule.target, address?.href], (node) => {
    const link = address ? element("a", "mono", address.href) : null;
    if (link) {
      link.href = address.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
    }
    fields(node, [
      ["规则 ID", copyable("规则 ID", rule.id)],
      ["本地监听", copyable("本地监听地址", local)],
      ["转发目标", rule.bind_only ? "由路由器转发" : copyable("转发目标", rule.target)],
      ["公网映射", rule.mode === "stun" ? copyable("公网映射", status.mapped) : ""],
      ["公开入口", link],
    ]);
  });
  const runtime = [
    ...(isForward ? [] : [["验证", status.verification || "—"]]), ["网卡", status.network || rule.interface], ["探测服务器", status.observer],
    ["保活", status.keepalive], ["NAT-PMP 网关", status.gateway || rule.natpmp_gateway],
    ["UPnP", status.upnp || (rule.upnp ? "等待映射" : "")],
    ["Webhook", status.webhook || ((rule.webhook_url || rule.webhook_global) && ((rule.webhook_global ? globalWebhook.webhook_trigger : rule.webhook_trigger) === "mapped" ? "等待 STUN 公网映射" : "等待公网验证"))],
    ["流量", trafficText(entry)],
    ["错误", status.error],
    ["最近检测", formatTime(status.checked_at) || "—"], ["状态更新", formatTime(status.updated_at)],
  ];
  whenChanged(byID("detail-runtime"), runtime, (node) => fields(node, runtime));
}

function updateInterfaces(interfaces) {
  const stamp = JSON.stringify(interfaces);
  if (stamp === interfaceOptions) return;
  interfaceOptions = stamp;
  const options = interfaces.map(({ name, addresses }) => {
    const option = element("option");
    option.value = name;
    option.label = (addresses ?? []).join("、");
    return option;
  });
  byID("interface-names").replaceChildren(...options);
}

async function request(path, { method = "GET", body, timeout = 8000 } = {}) {
  const headers = { Accept: "application/json" };
  if (method !== "GET") {
    if (!token) throw new Error("尚未连接管理服务，请稍后重试。");
    headers["X-CSRF-Token"] = token;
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

async function refresh() {
  const current = ++readVersion;
  try {
    const data = await request("/api/rules");
    if (current !== readVersion) return;
    if (data?.disabled === true) {
      window.EasyUI?.markFeatureOff();
      return;
    }
    if (!data || typeof data.csrf !== "string" || !data.csrf || !Array.isArray(data.rules)) {
      throw new Error("管理服务没有返回规则列表。");
    }
    token = data.csrf;
    entries = new Map(data.rules.map((entry) => [entry.rule.id, entry]));
    globalWebhook = data.global_webhook ?? {};
    updateInterfaces(data.interfaces ?? []);
    lastSync = new Date().toLocaleTimeString("zh-CN", { hour12: false });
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
  await refresh();
  if (window.EasyUI?.featureOff) return;
  refreshLogs();
  setTimeout(poll, 1000);
}

function control(name) {
  return form.elements.namedItem(name);
}

function fieldState() {
  const stun = !isForward;
  const tcp = control("protocol").value === "tcp";
  const bindOnly = stun && control("bind_only").checked;
  const upnpTarget = bindOnly && control("upnp").checked;
  const simple = modeButtons.length > 0 && editorMode === "simple";
  byID("bind-only-field").hidden = !stun || simple;
  byID("bind-only-help").hidden = !bindOnly || simple;
  const scriptField = byID("script-field") ?? null;
  if (scriptField) scriptField.hidden = simple;
  const networkTab = editorTabs.find((tab) => tab.dataset.editorPane === "network");
  networkTab.hidden = simple;
  if (simple && editorPane === "network") showEditorPane("basic");
  byID("target-field").hidden = bindOnly && !upnpTarget;
  control("target").required = !bindOnly || upnpTarget;
  control("target").disabled = bindOnly && !upnpTarget;
  byID("natpmp-field").hidden = !stun;
  byID("upnp-field").hidden = !stun;
  control("upnp").disabled = !stun;
  control("upnp_gateway").disabled = !stun || !control("upnp").checked;
  control("natpmp_gateway").disabled = !stun;
  byID("stun-field").hidden = !stun;
  control("stun_servers").disabled = !stun;
  byID("keepalive-field").hidden = !stun || !tcp;
  control("keepalive_url").disabled = !stun || !tcp;
  byID("tls-fields").hidden = !tcp || bindOnly;
  byID("delivery-section").hidden = !stun && !tcp;
  control("tls_cert").disabled = !tcp || bindOnly;
  control("tls_key").disabled = !tcp || bindOnly;
  byID("verify-field").hidden = !stun;
  control("verify_url").disabled = !stun;
  byID("verify-disabled-field").hidden = !stun;
  byID("host-field").hidden = !stun || !tcp;
  control("public_host").disabled = !stun || !tcp;
  const useGlobal = stun && control("webhook_global").checked;
  byID("webhook-global-field").hidden = !stun;
  byID("webhook-field").hidden = !stun || useGlobal;
  setText(byID("webhook-global-summary"), globalWebhookSummary(useGlobal));
  const webhookTab = editorTabs.find((tab) => tab.dataset.editorPane === "webhook");
  webhookTab.hidden = !stun;
  if (!stun && editorPane === "webhook") showEditorPane("basic");
  control("webhook_url").disabled = !stun || useGlobal;
  byID("load-global-webhook").hidden = !globalWebhook.webhook_url;
  webhookFieldState(tcp);
}

function globalWebhookSummary(useGlobal) {
  const g = globalWebhook;
  if (!g.webhook_url) return "尚未设置全局 Webhook。取消勾选后填写配置，点「保存为全局 Webhook」即可创建。";
  const detail = `${g.webhook_method || "POST"} ${g.webhook_url}` + (g.webhook_bearer_token_set ? " · 已设置 Token" : "") + (g.webhook_url.startsWith("http://") ? " · ⚠ HTTP 明文" : "");
  return (useGlobal ? "当前使用：" : "全局配置：") + detail + "。修改全局配置会立即作用于所有使用它的规则。";
}

function setGlobalStatus(message, state = "") {
  const status = byID("webhook-global-status");
  status.dataset.state = state;
  setText(status, message);
}

function loadGlobalWebhook() {
  const g = globalWebhook;
  control("webhook_url").value = g.webhook_url || "";
  populateWebhook(g);
  control("webhook_headers").value = "";
  control("webhook_bearer_token").value = "";
  fieldState();
  setGlobalStatus("已载入全局配置。Token 和请求头不会回显，留空即保留原值。", "success");
}

async function saveGlobalWebhook() {
  const button = byID("save-global-webhook");
  try {
    const rule = { webhook_url: control("webhook_url").value.trim(), protocol: control("protocol").value };
    if (!rule.webhook_url) throw new Error("请先填写 Webhook 请求地址。");
    if (!control("webhook_method").value) throw new Error("全局 Webhook 需要选择自定义请求方式（不能用默认事件 JSON）。");
    readWebhook(rule, false);
    const body = {};
    for (const [key, value] of Object.entries(rule)) if (key.startsWith("webhook_")) body[key] = value;
    if (!window.confirm("保存后，所有使用全局 Webhook 的规则会被重新启动并使用新配置。继续吗？")) return;
    button.disabled = true;
    globalWebhook = await request("/api/webhook-global", { method: "PUT", body });
    fieldState();
    setGlobalStatus("全局 Webhook 已保存。", "success");
  } catch (error) {
    setGlobalStatus(error.message || "保存全局 Webhook 失败。", "error");
  } finally {
    button.disabled = false;
  }
}

function webhookFieldState(tcp) {
  const plain = control("webhook_method").value !== "" && webhookEndpoint(control("webhook_url").value.trim().replace(/#\{[a-z_]+\}/g, "1"))?.protocol === "http:";
  byID("webhook-http-warning").hidden = !plain;
  const hasURL = !control("webhook_url").disabled && control("webhook_url").value.trim() !== "";
  const method = control("webhook_method").value;
  const custom = hasURL && method !== "";
  const hasBody = custom && method !== "GET" && method !== "HEAD";
  const matchBody = custom && method !== "HEAD";
  byID("webhook-method-field").hidden = !hasURL;
  byID("webhook-legacy").hidden = !hasURL || custom;
  byID("webhook-options").hidden = !custom;
  byID("webhook-test-section").hidden = !hasURL;
  byID("webhook-body-field").hidden = !hasBody;
  byID("webhook-success-field").hidden = !matchBody;
  control("webhook_retries").disabled = !custom;
  const hasRetry = custom && Number(control("webhook_retries").value) > 0;
  control("webhook_retry_interval_seconds").disabled = !hasRetry;
  control("webhook_retry_strategy").disabled = !hasRetry;
  const mapped = control("webhook_trigger").value === "mapped";
  setText(byID("webhook-help"), mapped
    ? "发现公网 IP 和端口便推送。请先确认映射在外网可访问。"
    : tcp
      ? "检测 HTTPS 可访问且证书可信后推送。需要公网验证服务与公开域名。"
      : "公网探针确认 UDP 可达后推送。需要配置公网验证服务。");
  updateTestButton();
}

function populateWebhook(rule) {
  control("webhook_method").value = rule?.webhook_url ? rule.webhook_method || "" : "POST";
  control("webhook_trigger").value = rule?.webhook_trigger || (rule?.verify_url ? "verified" : "mapped");
  control("webhook_body").value = rule?.webhook_body || "";
  control("webhook_retries").value = rule?.webhook_retries || 0;
  control("webhook_retry_interval_seconds").value = rule?.webhook_retry_interval_seconds || 5;
  control("webhook_timeout_seconds").value = rule?.webhook_timeout_seconds || 8;
  control("webhook_retry_strategy").value = rule?.webhook_retry_strategy || "fixed";
  control("webhook_success_statuses").value = rule?.webhook_success_statuses || "";
  control("webhook_success_contains").value = rule?.webhook_success_contains || "";
  byID("webhook-clear-token").hidden = !rule?.webhook_bearer_token_set;
  control("webhook_bearer_token").placeholder = rule?.webhook_bearer_token_set ? "已设置，留空保留" : "可选";
  const headers = rule?.webhook_header_names ?? [];
  byID("webhook-clear-headers").hidden = headers.length === 0;
  setText(byID("webhook-header-status"), headers.length
    ? "已设置 " + headers.join("、") + "。留空保留，新输入会替换现有请求头。"
    : "也可直接填写 Authorization: Bearer …。");
}

function showEditorPane(pane) {
  editorPane = pane;
  for (const tab of editorTabs) {
    const current = tab.dataset.editorPane === pane;
    tab.setAttribute("aria-pressed", String(current));
    byID(tab.getAttribute("aria-controls")).hidden = !current;
  }
  editor.querySelector(".edit-body").scrollTop = 0;
}

function setEditorMode(mode, remember = false) {
  if (modeButtons.length === 0) return;
  editorMode = mode;
  for (const button of modeButtons) button.setAttribute("aria-pressed", String(button.dataset.editorMode === mode));
  if (remember) localStorage.setItem(EDITOR_MODE_KEY, mode);
  fieldState();
}

// 规则已用到高级选项时直接打开高级模式，避免这些设置被隐藏；否则沿用上次选择的模式。
function usesAdvanced(rule) {
  if (!rule) return false;
  const listen = endpoint(rule.listen ?? "");
  return Boolean(
    (listen && (listen.host !== "0.0.0.0" || listen.port !== 0)) || rule.interface || rule.bind_only || rule.upnp ||
    rule.natpmp_gateway || rule.firewall_auto || rule.stun_servers?.length || rule.keepalive_url ||
    (rule.interval_seconds && rule.interval_seconds !== 15) || rule.max_connections || rule.tls_cert ||
    rule.verify_url || rule.public_host || rule.verify_disabled || rule.script);
}

function splitListen(value) {
  const listen = endpoint(value ?? "");
  listenIP.value = listen && listen.host !== "0.0.0.0" ? listen.host : "";
  listenPort.value = listen && listen.port !== 0 ? String(listen.port) : "";
}

function joinListen() {
  const host = listenIP.value.trim();
  const port = listenPort.value.trim();
  if (host && !ipv4(host)) throw new Error("本地 IP 须为 IPv4 地址，留空自动。");
  if (port && (!/^\d{1,5}$/.test(port) || Number(port) > 65535)) throw new Error("本地端口须为 0 到 65535，留空随机。");
  return `${host || "0.0.0.0"}:${Number(port || 0)}`;
}

function showEditor(rule, trigger) {
  if (editorSaving || editor.open) return;
  editorTrigger = trigger;
  if (details.open) details.close();
  form.reset();
  ++editorSession;
  editingID = rule?.id ?? null;
  for (const name of textFields) {
    control(name).value = rule?.[name] || (name === "protocol" ? "tcp" : name === "mode" ? pageMode : "");
  }
  for (const name of ["bind_only", "firewall_auto", "verify_disabled", "upnp"]) {
    control(name).checked = Boolean(rule?.[name]);
  }
  control("enabled").checked = rule?.enabled ?? true;
  control("interval_seconds").value = rule?.interval_seconds ?? 15;
  control("max_connections").value = rule?.max_connections || "";
  control("stun_servers").value = (rule?.stun_servers ?? []).join("\n");
  if (listenIP) splitListen(rule?.listen);
  if (control("script")) control("script").value = rule?.script || "";
  if (modeButtons.length) {
    editorMode = usesAdvanced(rule) ? "advanced" : (localStorage.getItem(EDITOR_MODE_KEY) === "advanced" ? "advanced" : "simple");
    for (const button of modeButtons) button.setAttribute("aria-pressed", String(button.dataset.editorMode === editorMode));
  }
  populateWebhook(rule);
  control("webhook_global").checked = Boolean(rule?.webhook_global);
  setGlobalStatus("多条规则共用同一接口时，把当前配置存为全局，其它规则勾选「使用全局 Webhook」即可，无需重复填写地址和令牌。");
  byID("webhook-test-section").open = false;
  byID("webhook-test-endpoint").value = entries.get(editingID)?.status?.mapped || "";
  setTestResult("");
  showEditorPane("basic");
  setText(byID("form-error"), "");
  setText(byID("editor-title"), (rule ? "编辑" : "添加") + pageText.noun);
  fieldState();
  updateList();
  editor.showModal();
  control("name").focus();
}

function closeEditor() {
  ++editorSession;
  editingID = null;
  editor.close();
  setText(byID("form-error"), "");
  focusOrigin(editorTrigger);
}

function focusOrigin(origin) {
  if (origin?.isConnected && !origin.closest("[hidden]")) origin.focus();
  else byID("new-rule").focus();
}

// 0.0.0.0 表示自动选择默认出口网卡，端口 0 表示随机端口。
function listenLabel(value) {
  const listen = endpoint(value ?? "");
  if (!listen || listen.host !== "0.0.0.0") return value;
  return listen.port ? `自动:${listen.port}` : "自动";
}

function ipv4(value) {
  const segments = value.split(".");
  return segments.length === 4 && segments.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function endpoint(value) {
  const match = /^(\[[^\]\s]+\]|[^:/\s]+):(\d{1,5})$/.exec(value);
  if (!match || Number(match[2]) > 65535) return null;
  return { host: match[1], port: Number(match[2]) };
}

function ruleFromForm() {
  const rule = {};
  for (const name of textFields) {
    const input = control(name);
    rule[name] = input.disabled ? "" : input.value.trim();
  }
  rule.mode = pageMode;
  if (listenIP) rule.listen = joinListen();
  rule.script = control("script")?.value.trim() ?? "";
  rule.enabled = control("enabled").checked;
  rule.bind_only = rule.mode === "stun" && control("bind_only").checked;
  rule.firewall_auto = control("firewall_auto").checked;
  rule.upnp = rule.mode === "stun" && control("upnp").checked;
  rule.verify_disabled = rule.mode === "stun" && control("verify_disabled").checked;
  rule.interval_seconds = Number(control("interval_seconds").value);
  const maxConnections = control("max_connections").value.trim();
  rule.max_connections = maxConnections ? Number(maxConnections) : 0;
  if (!Number.isInteger(rule.max_connections) || rule.max_connections < 0 || rule.max_connections > 4096) {
    throw new Error("最大并发连接数需为 1 到 4096 的整数，留空使用默认值 1024。");
  }
  rule.stun_servers = control("stun_servers").disabled ? [] : control("stun_servers").value.split(/[,\r\n]+/).map((entry) => entry.trim()).filter(Boolean);

  const listen = endpoint(rule.listen);
  if (!rule.name) throw new Error("请输入规则名称。");
  if (!listen || !ipv4(listen.host)) throw new Error("监听地址须为 IPv4:端口，0.0.0.0 表示自动选择。");
  if (listen.port === 0 && rule.bind_only) throw new Error("仅建立映射需要在高级选项里填写固定的本地端口。");
  if ((!rule.bind_only || rule.upnp) && !endpoint(rule.target)?.port) throw new Error("请输入有效的转发目标 host:port。");
  if (rule.bind_only && rule.upnp && !ipv4(endpoint(rule.target).host)) throw new Error("配合 UPnP 时转发目标须为局域网 IPv4:端口。");
  if (rule.natpmp_gateway && !ipv4(rule.natpmp_gateway)) throw new Error("NAT-PMP 网关须为 IPv4 地址。");
  if (rule.upnp_gateway && !ipv4(rule.upnp_gateway)) throw new Error("UPnP 网关须为 IPv4 地址，留空自动发现。");
  if (rule.stun_servers.some((server) => !endpoint(server)?.port)) throw new Error("请为每台 STUN 服务器填写有效的 host:port。");
  if (Boolean(rule.tls_cert) !== Boolean(rule.tls_key)) throw new Error("请同时填写 TLS 证书和私钥路径。");
  if (rule.verify_url && !externalHTTPS(rule.verify_url)) throw new Error("公网验证服务须使用 HTTPS。");
  if (rule.mode === "stun" && control("webhook_global").checked) {
    if (!globalWebhook.webhook_url) throw new Error("尚未设置全局 Webhook，请先把一份 Webhook 配置保存为全局。");
    rule.webhook_global = true;
    rule.webhook_url = "";
  } else if (rule.webhook_url) readWebhook(rule);
  return rule;
}

function readWebhook(rule, requireVerification = true) {
  const method = control("webhook_method").value;
  const trigger = method ? control("webhook_trigger").value : "verified";
  rule.webhook_url = rule.webhook_url.replace(/^https\\:\/\//, "https://");
  const sample = {
    ip: "198.51.100.1", port: "12345", address: "198.51.100.1:12345",
    rule_id: "example-rule", rule_name: "example-rule", protocol: "tcp", event: "tcp_mapping_observed",
  };
  const url = method
    ? rule.webhook_url.replace(/#\{([a-z_]+)\}/g, (placeholder, key) => Object.hasOwn(sample, key) ? sample[key] : placeholder)
    : rule.webhook_url;
  const endpointURL = method ? webhookEndpoint(url) : externalHTTPS(url);
  if (!endpointURL || endpointURL.hash) {
    throw new Error(method ? "Webhook 地址须为有效的 HTTP 或 HTTPS URL。" : "默认事件 JSON 模式的 Webhook 地址须为 HTTPS URL。");
  }
  if (requireVerification && trigger === "verified" && (!rule.verify_url || rule.protocol === "tcp" && !rule.public_host)) {
    throw new Error("Webhook 触发条件为公网验证时，需要公网验证服务。TCP 规则还须填写公开 HTTPS 域名。");
  }
  if (!method) {
    // Switching to the default JSON event clears any rule-level auth.
    rule.webhook_bearer_token = "";
    rule.webhook_headers = {};
    return;
  }
  rule.webhook_method = method;
  rule.webhook_trigger = trigger;
  if (method !== "GET" && method !== "HEAD") rule.webhook_body = control("webhook_body").value;
  if (method !== "HEAD") rule.webhook_success_contains = control("webhook_success_contains").value;
  rule.webhook_timeout_seconds = Number(control("webhook_timeout_seconds").value) || 8;
  rule.webhook_success_statuses = control("webhook_success_statuses").value.trim();
  rule.webhook_retries = Number(control("webhook_retries").value);
  if (rule.webhook_retries > 0) {
    rule.webhook_retry_interval_seconds = Number(control("webhook_retry_interval_seconds").value);
    rule.webhook_retry_strategy = control("webhook_retry_strategy").value;
  }
  const bearer = control("webhook_bearer_token").value.trim().replace(/^Bearer\s+/i, "");
  if (bearer || control("webhook_clear_token").checked) rule.webhook_bearer_token = bearer;
  const headerText = control("webhook_headers").value.trim();
  if (headerText || control("webhook_clear_headers").checked) {
    rule.webhook_headers = parseWebhookHeaders(headerText);
  }
}

function setTestResult(message, state = "") {
  const result = byID("webhook-test-result");
  result.dataset.state = state;
  setText(result, message);
}

function updateTestButton() {
  const button = byID("test-webhook");
  button.disabled = !token || sendingTest || editorSaving || !control("webhook_url").value.trim();
  setText(button, sendingTest ? "正在发送…" : "发送测试请求");
}

function readTestDraft() {
  const rule = {};
  for (const name of ["name", "protocol", "public_host", "webhook_url"]) rule[name] = control(name).value.trim();
  if (!rule.webhook_url) throw new Error("请输入 Webhook 请求地址。");
  const testEndpoint = byID("webhook-test-endpoint").value.trim();
  if (testEndpoint && !endpoint(testEndpoint)?.port) {
    throw new Error("请输入用于测试的 IP 和端口。IPv6 地址须使用方括号。");
  }
  readWebhook(rule, false);
  return {
    rule,
    ...(editingID && { rule_id: editingID }),
    ...(testEndpoint && { endpoint: testEndpoint }),
  };
}

async function testWebhook() {
  if (sendingTest || editorSaving) return;
  let draft;
  try {
    draft = readTestDraft();
  } catch (error) {
    setTestResult(error.message, "error");
    return;
  }
  const session = editorSession;
  const revision = webhookRevision;
  sendingTest = true;
  updateTestButton();
  setTestResult("正在发送测试请求…");
  try {
    const result = await request("/api/rules/webhook/test", {
      method: "POST", body: draft, timeout: 65000,
    });
    if (session !== editorSession) return;
    if (revision !== webhookRevision) {
      setTestResult("配置已修改，请重新试发以验证当前设置。");
      return;
    }
    if (typeof result?.ok !== "boolean") throw new Error("管理服务没有返回试发结果。");
    const parts = [
      result.ok ? "测试通过" : "测试失败",
      result.method,
      result.status_code && "HTTP " + result.status_code,
      Number.isFinite(result.elapsed_ms) && result.elapsed_ms + " ms",
      typeof result.matched === "boolean" && (result.matched ? "已匹配响应关键字" : "响应未匹配关键字"),
      result.error,
    ];
    setTestResult(parts.filter(Boolean).join(" · "), result.ok ? "success" : "error");
  } catch (error) {
    if (session === editorSession) {
      if (revision !== webhookRevision) setTestResult("配置已修改，请重新试发以验证当前设置。");
      else setTestResult(error.name === "TimeoutError" ? "等待试发结果超时。" : error.message || "测试失败。", "error");
    }
  } finally {
    sendingTest = false;
    updateTestButton();
  }
}

function updateWebhookRevision({ target }) {
  if (target.name?.startsWith("webhook_") || target.id === "webhook-test-endpoint"
      || ["name", "protocol", "public_host"].includes(target.name)) {
    ++webhookRevision;
    if (!sendingTest && byID("webhook-test-result").textContent) {
      setTestResult("配置已修改，请重新试发以验证当前设置。");
    }
  }
}

function parseWebhookHeaders(text) {
  const headers = Object.create(null);
  const names = new Set();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const separator = line.indexOf(":");
    const name = line.slice(0, separator).trim();
    if (separator < 1 || !name || /\s/.test(name)) throw new Error("请求头格式应为「名称: 值」，每行一项。");
    if (names.has(name.toLowerCase())) throw new Error("请求头名称不能重复。");
    names.add(name.toLowerCase());
    headers[name] = line.slice(separator + 1).trim();
  }
  return headers;
}

function rulePath(id) {
  return "/api/rules/" + encodeURIComponent(id);
}

async function runAction(id, action) {
  const current = entries.get(id);
  if (!current || active.has(id) || editorSaving && editingID === id) return;
  active.add(id);
  ++readVersion;
  updateList();
  setNotice("");
  try {
    if (action === "check") {
      await request(rulePath(id) + "/check", { method: "POST" });
      setNotice("已请求立即检测。");
    } else if (action === "toggle") {
      const entry = await request(rulePath(id), { method: "PATCH", body: { enabled: !current.rule.enabled } });
      ++readVersion;
      entries.set(id, entry);
      setNotice(current.rule.enabled ? "已停用规则。" : "已启用规则。");
    } else {
      await request(rulePath(id), { method: "DELETE" });
      ++readVersion;
      entries.delete(id);
      details.close();
      setNotice("已删除规则。");
      byID("new-rule").focus();
    }
  } catch (error) {
    setNotice(error.message || "操作失败。", true);
  } finally {
    active.delete(id);
    updateList();
    await refresh();
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (editorSaving || editingID !== null && active.has(editingID)) return;
  let rule;
  try {
    rule = ruleFromForm();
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
    const entry = await request(id === null ? "/api/rules" : rulePath(id), {
      method: id === null ? "POST" : "PUT",
      body: rule,
    });
    ++readVersion;
    entries.set(entry.rule.id, entry);
    if (id === null) {
      resetFilters();
      editorTrigger = byID("new-rule");
    }
    closeEditor();
    setNotice(id === null ? "已添加规则。" : "已保存规则。");
  } catch (error) {
    setText(byID("form-error"), error.message || "保存失败。");
  } finally {
    editorSaving = false;
    if (id !== null) active.delete(id);
    updateList();
    await refresh();
  }
});

form.addEventListener("invalid", (event) => {
  if (showingInvalidField) return;
  showingInvalidField = true;
  const pane = event.target.closest("[data-form-pane]")?.dataset.formPane;
  if (pane && pane !== editorPane) showEditorPane(pane);
  setTimeout(() => { showingInvalidField = false; }, 0);
}, true);
form.addEventListener("change", fieldState);
form.addEventListener("input", updateWebhookRevision);
form.addEventListener("change", updateWebhookRevision);
control("webhook_url").addEventListener("input", () => webhookFieldState(control("protocol").value === "tcp"));
control("webhook_retries").addEventListener("input", () => webhookFieldState(control("protocol").value === "tcp"));
byID("test-webhook").addEventListener("click", testWebhook);
byID("save-global-webhook").addEventListener("click", saveGlobalWebhook);
byID("load-global-webhook").addEventListener("click", loadGlobalWebhook);
byID("webhook-test-endpoint").addEventListener("keydown", (event) => {
  if (event.key === "Enter") event.preventDefault();
});
for (const tab of editorTabs) tab.addEventListener("click", () => showEditorPane(tab.dataset.editorPane));
for (const button of modeButtons) button.addEventListener("click", () => setEditorMode(button.dataset.editorMode, true));
for (const tab of detailTabs) tab.addEventListener("click", () => showDetailPane(tab.dataset.detailPane));
for (const id of ["log-level", "log-kind", "log-search"]) byID(id).addEventListener("input", renderLogs);
byID("reload-logs").addEventListener("click", () => refreshLogs(true));

function resetFilters() {
  search.value = "";
  stateFilter.value = "all";
}

search.addEventListener("input", updateList);
stateFilter.addEventListener("change", updateList);
for (const button of overviewButtons) {
  button.addEventListener("click", () => {
    stateFilter.value = button.dataset.overview;
    updateList();
  });
}
byID("empty-action").addEventListener("click", (event) => {
  if (!token) refresh();
  else if (ownCount() === 0) showEditor(null, event.currentTarget);
  else {
    resetFilters();
    updateList();
    search.focus();
  }
});
byID("new-rule").addEventListener("click", (event) => showEditor(null, event.currentTarget));
byID("cancel-editor").addEventListener("click", closeEditor);
byID("close-editor").addEventListener("click", closeEditor);
editor.addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!editorSaving) closeEditor();
});
byID("close-details").addEventListener("click", () => details.close());
details.addEventListener("close", () => {
  logsRequest = null;
  if (!editor.open) focusOrigin(detailTrigger);
});
byID("edit-rule").addEventListener("click", () => {
  const entry = entries.get(selectedID);
  if (entry) showEditor(entry.rule, detailTrigger);
});
byID("check-rule").addEventListener("click", () => runAction(selectedID, "check"));
byID("toggle-rule").addEventListener("click", () => runAction(selectedID, "toggle"));
byID("delete-rule").addEventListener("click", () => {
  const entry = entries.get(selectedID);
  if (entry) {
    setText(byID("delete-description"), `将停止并删除「${entry.rule.name}」，此操作无法撤销。`);
    deletion.returnValue = "";
    deletion.showModal();
    updateDetails();
  }
});
deletion.addEventListener("close", () => {
  updateDetails();
  if (deletion.returnValue === "delete") runAction(selectedID, "delete");
  else if (details.open) byID("delete-rule").focus();
});

if (isForward) {
  setText(editorTabs.find((tab) => tab.dataset.editorPane === "network"), pageText.tab);
  setText(byID("delivery-title"), pageText.tls);
  setText(byID("probe-title"), "检测间隔");
}

// 先等功能开关状态：功能关闭时不启动轮询（ui.js 不可用时直接启动）。
(window.EasyUI?.ready ?? Promise.resolve()).then(() => {
  if (!window.EasyUI?.featureOff) poll();
});
