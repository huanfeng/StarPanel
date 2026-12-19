"use strict";

const byID = (id) => document.getElementById(id);
const list = byID("task-list");
const editor = byID("task-editor");
const form = byID("task-form");
const save = byID("save-task");
const connection = byID("connection-status");
const logDialog = byID("log-dialog");
const deletion = byID("delete-dialog");
const cards = new Map();
const active = new Set();

const POLL_MS = 3000;
const phaseLabels = { starting: "启动中", checking: "检测中", ok: "正常", error: "异常", disabled: "已停用" };
const phaseClass = { starting: "starting", checking: "starting", ok: "reachable", error: "error", disabled: "" };
const providerLabels = { cloudflare: "Cloudflare", webhook: "Webhook" };
const sourceLabels = { interface: "网卡", http: "HTTP 查询", rule: "STUN 规则" };
const versionLabels = { ipv4: "IPv4", ipv6: "IPv6", both: "IPv4 + IPv6" };
const recordStates = { created: "已创建", updated: "已更新", unchanged: "无变化", error: "失败" };
const logLevels = { info: "信息", success: "成功", warn: "警告", error: "错误" };
const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const logDateFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});

let entries = new Map();
let interfaces = [];
let stunRules = [];
let accounts = [];
let defaultURLs = { ipv4: [], ipv6: [] };
let token = "";
let editingID = null;
let editorSaving = false;
let editorTrigger = null;
let readVersion = 0;
let lastSync = "";
let offline = false;
let logTaskID = null;
let logTrigger = null;
let logEvents = [];
let logsRequest = null;
let logsUpdatedAt = 0;
let logsError = "";
let deleteTrigger = null;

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

// 操作结果统一用 toast（ui.js）提示，不在页面里插入提示元素。
function setNotice(message, isError = false) {
  if (message) window.EasyUI?.toast(message, { type: isError ? "error" : "success" });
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

function taskPath(id) {
  return "/api/ddns/" + encodeURIComponent(id);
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

/* ---------- 任务卡片 ---------- */

function fact(label, className) {
  const wrap = element("div", "ddns-fact");
  const dt = element("dt", null, label);
  const dd = element("dd", className);
  wrap.append(dt, dd);
  return { wrap, dd };
}

function createCard(id) {
  const root = element("article", "ddns-card");
  const name = element("h3", "ddns-name");
  const provider = element("span", "protocol");
  const title = element("div", "ddns-title");
  title.append(name, provider);
  const phase = element("span", "status");
  const toggle = createButton("", () => runAction(id, "toggle"), "rule-switch");
  toggle.setAttribute("role", "switch");
  const state = element("div", "row-state");
  state.append(phase, toggle);
  const head = element("header", "ddns-card-head");
  head.append(title, state);

  const facts = {
    domains: fact("域名"),
    source: fact("IP 来源"),
    ipv4: fact("IPv4", "mono"),
    ipv6: fact("IPv6", "mono"),
    result: fact("最近结果"),
    error: fact("错误", "error-text"),
    checked: fact("最近检查"),
  };
  const dl = element("dl", "ddns-facts");
  dl.append(...Object.values(facts).map((item) => item.wrap));

  const summary = element("summary", null, "域名记录");
  const records = element("ul", "ddns-records");
  const detail = element("details", "ddns-record-box");
  detail.append(summary, records);

  const run = createButton("立即更新", () => runAction(id, "run"), "ddns-run");
  const logs = createButton("运行日志", (event) => showLogs(id, event.currentTarget));
  const edit = createButton("编辑", (event) => showEditor(entries.get(id)?.task, event.currentTarget));
  const remove = createButton("删除", (event) => confirmDelete(id, event.currentTarget), "danger");
  const actions = element("div", "ddns-actions");
  actions.append(run, logs, edit, remove);

  root.append(head, dl, detail, actions);
  return { root, name, provider, phase, toggle, facts, detail, summary, records, run, logs, edit, remove };
}

function phaseOf({ task, status = {} }) {
  if (!task.enabled) return "disabled";
  return Object.hasOwn(phaseLabels, status.phase) ? status.phase : "starting";
}

function sourceText(task, ifaces = interfaces, rules = stunRules) {
  const source = task.source ?? {};
  switch (source.type) {
    case "interface": return "网卡 " + (source.interface || "—");
    case "rule": {
      const rule = rules.find((item) => item.id === source.rule_id);
      return "STUN 规则 " + (rule ? rule.name : source.rule_id || "—");
    }
    case "http": return source.http_urls?.length ? "HTTP 查询（" + source.http_urls.length + " 个自定义地址）" : "HTTP 查询（内置列表）";
    default: return "—";
  }
}

function updateCard(card, entry) {
  const { task } = entry;
  const status = entry.status ?? {};
  const phase = phaseOf(entry);
  const busy = active.has(task.id);
  setText(card.name, task.name);
  const account = task.account ? accounts.find((item) => item.id === task.account) : null;
  const providerLabel = providerLabels[task.provider] ?? task.provider;
  setText(card.provider, providerLabel + (account && account.name !== providerLabel ? " · " + account.name : ""));
  card.phase.className = "status " + (phaseClass[phase] ?? "");
  setText(card.phase, phaseLabels[phase]);
  card.toggle.setAttribute("aria-label", "启用「" + task.name + "」");
  card.toggle.setAttribute("aria-checked", String(task.enabled));
  card.toggle.title = task.enabled ? "停用任务" : "启用任务";
  card.toggle.disabled = busy;

  whenChanged(card.facts.domains.dd, task.domains, (node) => {
    node.replaceChildren(...(task.domains ?? []).map((domain) => element("span", "ddns-domain", domain)));
  });
  setText(card.facts.source.dd, sourceText(task) + " · " + (versionLabels[task.ip_version] ?? task.ip_version) +
    " · 每 " + task.interval_seconds + " 秒");
  const wantV4 = task.ip_version !== "ipv6";
  const wantV6 = task.ip_version !== "ipv4";
  card.facts.ipv4.wrap.hidden = !wantV4;
  card.facts.ipv6.wrap.hidden = !wantV6;
  setText(card.facts.ipv4.dd, status.ipv4 || "—");
  setText(card.facts.ipv6.dd, status.ipv6 || "—");
  setText(card.facts.result.dd, status.last_result || "—");
  card.facts.error.wrap.hidden = !status.error;
  setText(card.facts.error.dd, status.error || "");
  const checked = formatTime(status.checked_at);
  setText(card.facts.checked.dd, checked || "—");

  const records = status.records ?? [];
  card.detail.hidden = records.length === 0;
  setText(card.summary, "域名记录（" + records.length + "）");
  whenChanged(card.records, records, (node) => {
    node.replaceChildren(...records.map((record) => {
      const item = element("li");
      const meta = element("div", "log-meta");
      const badge = element("span", "log-level", recordStates[record.result] ?? record.result ?? "");
      badge.dataset.level = record.result === "error" ? "error" : (record.result === "updated" || record.result === "created") ? "success" : "info";
      meta.append(badge, element("span", "mono", record.domain + " · " + record.type));
      const when = formatTime(record.updated_at);
      if (when) meta.append(element("time", null, when));
      item.append(meta, element("p", "mono", [record.ip, record.error].filter(Boolean).join(" · ") || "—"));
      return item;
    }));
  });

  card.run.disabled = !task.enabled || busy || !token;
  card.run.setAttribute("aria-label", "立即更新「" + task.name + "」");
  card.logs.setAttribute("aria-label", "查看「" + task.name + "」运行日志");
  card.edit.setAttribute("aria-label", "编辑「" + task.name + "」");
  card.remove.setAttribute("aria-label", "删除「" + task.name + "」");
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
    // 保持服务端顺序；仅在位置不对时移动，避免打断焦点。
    const expected = previous ? previous.nextElementSibling : list.firstElementChild;
    if (expected !== card.root) list.insertBefore(card.root, expected);
    previous = card.root;
    updateCard(card, entry);
  }
  byID("new-task").disabled = !token;
  byID("empty-tasks").hidden = entries.size !== 0;
  byID("task-count").hidden = !token;
  setText(byID("task-count"), String(entries.size));
  byID("list-footer").hidden = !token;
  setText(byID("list-summary"), `共 ${entries.size} 个任务`);
  setText(byID("last-sync"), lastSync ? "已同步 " + lastSync : "");
  if (entries.size === 0) updateEmpty();
  save.disabled = !token || editorSaving;
  byID("close-editor").disabled = byID("cancel-editor").disabled = editorSaving;
  if (logDialog.open) updateLogTitle();
}

function updateEmpty() {
  const action = byID("empty-action");
  action.hidden = !token && !offline;
  if (!token) {
    setText(byID("empty-title"), offline ? "暂时无法读取任务" : "正在加载任务");
    setText(byID("empty-description"), offline ? "管理服务连接中断，页面会自动重试。" : "");
    setText(action, "立即重试");
  } else {
    setText(byID("empty-title"), "还没有 DDNS 任务");
    setText(byID("empty-description"), "添加任务后，面板会定时检查公网 IP 并更新域名解析。");
    setText(action, "添加任务");
  }
}

/* ---------- 轮询 ---------- */

async function refresh() {
  const current = ++readVersion;
  try {
    const data = await request("/api/ddns");
    if (current !== readVersion) return;
    if (data?.disabled === true) {
      window.EasyUI?.markFeatureOff();
      return;
    }
    if (!data || typeof data.csrf !== "string" || !data.csrf || !Array.isArray(data.tasks)) {
      throw new Error("管理服务没有返回 DDNS 任务列表。");
    }
    token = data.csrf;
    entries = new Map(data.tasks.map((view) => [view.task.id, view]));
    interfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
    stunRules = Array.isArray(data.rules) ? data.rules : [];
    accounts = Array.isArray(data.accounts) ? data.accounts : [];
    if (data.default_http_urls) defaultURLs = data.default_http_urls;
    // 账号标签页（ddns-accounts.js）共用这份数据。
    document.dispatchEvent(new CustomEvent("ddns:data", { detail: { accounts, tasks: data.tasks } }));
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
    if (action === "run") {
      const view = await request(taskPath(id) + "/run", { method: "POST" });
      if (view?.task) entries.set(id, view);
      setNotice("已请求立即更新。");
    } else if (action === "toggle") {
      const view = await request(taskPath(id), { method: "PATCH", body: { enabled: !current.task.enabled } });
      if (view?.task) entries.set(id, view);
      setNotice(current.task.enabled ? "已停用任务。" : "已启用任务。");
    } else {
      await request(taskPath(id), { method: "DELETE" });
      entries.delete(id);
      if (logDialog.open && logTaskID === id) logDialog.close();
      setNotice("已删除任务。");
      byID("new-task").focus();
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

function confirmDelete(id, trigger) {
  const entry = entries.get(id);
  if (!entry) return;
  deleteTrigger = trigger;
  deletion.dataset.id = id;
  setText(byID("delete-description"), `将停止并删除「${entry.task.name}」，已写入 DNS 的记录不会被移除，此操作无法撤销。`);
  deletion.returnValue = "";
  deletion.showModal();
}

deletion.addEventListener("close", () => {
  const id = deletion.dataset.id;
  if (deletion.returnValue === "delete" && id) runAction(id, "delete");
  else if (deleteTrigger?.isConnected) deleteTrigger.focus();
});

/* ---------- 运行日志 ---------- */

function updateLogTitle() {
  const entry = entries.get(logTaskID);
  if (!entry) {
    logDialog.close();
    return;
  }
  setText(byID("log-title"), entry.task.name);
}

function showLogs(id, trigger) {
  if (!entries.has(id)) return;
  logTaskID = id;
  logTrigger = trigger;
  logEvents = [];
  logsRequest = null;
  logsUpdatedAt = 0;
  logsError = "";
  byID("log-level").value = "all";
  byID("log-search").value = "";
  updateLogTitle();
  renderLogs();
  logDialog.showModal();
  byID("log-title").focus();
  refreshLogs(true);
}

function renderLogs() {
  const query = byID("log-search").value.trim().toLowerCase();
  const level = byID("log-level").value;
  const filtered = logEvents.filter((event) => (level === "all" || level === event.level)
    && (!query || String(event.message ?? "").toLowerCase().includes(query)));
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
  whenChanged(byID("log-history"), filtered, (node) => {
    const items = [...filtered].reverse().map((event) => {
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
    });
    node.replaceChildren(...items);
  });
}

async function refreshLogs(force = false) {
  if (!logDialog.open || logsRequest || !force && Date.now() - logsUpdatedAt < 2000) return;
  const pending = {};
  logsRequest = pending;
  byID("reload-logs").disabled = true;
  try {
    const result = await request(taskPath(logTaskID) + "/logs");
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
byID("reload-logs").addEventListener("click", () => refreshLogs(true));
byID("close-logs").addEventListener("click", () => logDialog.close());
logDialog.addEventListener("close", () => {
  logsRequest = null;
  if (logTrigger?.isConnected) logTrigger.focus();
  else byID("new-task").focus();
});

/* ---------- 编辑对话框 ---------- */

function control(name) {
  return form.elements.namedItem(name);
}

function isV6(address) {
  return String(address).includes(":");
}

function addressesOf(item) {
  return (item?.addresses ?? []).map((address) => String(address).replace(/\/\d+$/, ""));
}

function fillInterfaceOptions(selected) {
  const select = control("source_interface");
  const options = [new Option("请选择网卡", "")];
  let known = false;
  for (const item of interfaces) {
    const addresses = addressesOf(item);
    const label = item.name + (addresses.length ? "（" + addresses.join("、") + "）" : "（无地址）");
    options.push(new Option(label, item.name));
    if (item.name === selected) known = true;
  }
  if (selected && !known) options.push(new Option(selected + "（当前不可用）", selected));
  select.replaceChildren(...options);
  select.value = selected || "";
}

function fillRuleOptions(selected) {
  const select = control("source_rule");
  const options = [new Option("请选择规则", "")];
  let known = false;
  for (const rule of stunRules) {
    const state = !rule.probed ? "未配探针，直接采用映射" : rule.verified ? "已通过公网验证" : "未通过公网验证";
    options.push(new Option(`${rule.name} · ${rule.address || "暂无映射"} · ${state}`, rule.id));
    if (rule.id === selected) known = true;
  }
  if (selected && !known) options.push(new Option(selected + "（规则已不存在）", selected));
  select.replaceChildren(...options);
  select.value = selected || "";
}

function fillAccountOptions(selected) {
  const select = control("cf_account");
  const usable = accounts.filter((item) => item.provider === "cloudflare");
  const options = [new Option(usable.length ? "请选择账号" : "还没有账号，请先在「DNS 账号」中添加", "")];
  for (const item of usable) options.push(new Option(item.name, item.id));
  if (selected && !usable.some((item) => item.id === selected)) options.push(new Option("（账号已不存在）", selected));
  select.replaceChildren(...options);
  // 只有一个账号时新建任务直接选中它。
  select.value = selected || (usable.length === 1 ? usable[0].id : "");
}

function updateHTTPPlaceholder() {
  const version = control("ip_version").value;
  const list = version === "ipv6" ? defaultURLs.ipv6 : version === "both" ? [...defaultURLs.ipv4, ...defaultURLs.ipv6] : defaultURLs.ipv4;
  control("http_urls").placeholder = list?.length ? "留空使用内置列表：\n" + list.join("\n") : "留空使用内置列表";
}

function updateInterfaceHint() {
  const help = byID("interface-help");
  const name = control("source_interface").value;
  const item = interfaces.find((entry) => entry.name === name);
  const version = control("ip_version").value;
  if (!item) {
    setText(help, interfaces.length ? "选择用于读取公网地址的网卡。" : "没有发现可用网卡。");
    return;
  }
  const all = addressesOf(item);
  const v4 = all.filter((address) => !isV6(address));
  const v6 = all.filter(isV6);
  const parts = [];
  if (version !== "ipv6") parts.push(v4.length ? "IPv4：" + v4.join("、") : "该网卡没有 IPv4 地址");
  if (version !== "ipv4") parts.push(v6.length ? "IPv6：" + v6.join("、") : "该网卡没有 IPv6 地址");
  setText(help, parts.join("；") + "。");
}

function updateRuleHint() {
  const help = byID("rule-help");
  const rule = stunRules.find((entry) => entry.id === control("source_rule").value);
  const parts = [];
  if (rule) {
    parts.push(!rule.probed ? "该规则未配置公网探针，获得 STUN 映射后即采用。"
      : rule.verified ? "该规则的公网映射已通过公网验证。" : "该规则配置了公网探针，验证通过前不会更新。");
    parts.push("当前映射：" + (rule.address || "暂无") + "。");
  } else {
    parts.push(stunRules.length ? "选择提供公网映射的穿透规则。" : "还没有可用的 STUN 规则。");
  }
  if (control("ip_version").value !== "ipv4") parts.push("STUN 规则通常只提供 IPv4 公网地址。");
  setText(help, parts.join(""));
}

function formState() {
  const sourceType = control("source_type").value;
  for (const node of form.querySelectorAll("[data-source]")) {
    const on = node.dataset.source === sourceType;
    node.hidden = !on;
    for (const input of node.querySelectorAll("input, select, textarea")) input.disabled = !on;
  }
  const provider = control("provider").value;
  for (const node of form.querySelectorAll("[data-provider]")) {
    const on = node.dataset.provider === provider;
    node.hidden = !on;
    for (const input of node.querySelectorAll("input, select, textarea")) input.disabled = !on;
  }
  const srvAllowed = provider === "cloudflare" && sourceType === "rule";
  byID("cf-srv-field").hidden = !srvAllowed;
  control("cf_srv_names").disabled = !srvAllowed;
  if (provider === "webhook") {
    const method = control("wh_method").value;
    byID("wh-body-field").hidden = method === "GET";
    control("wh_body").disabled = method === "GET";
    const retrying = Number(control("wh_retries").value) > 0;
    control("wh_retry_interval_seconds").disabled = !retrying;
    control("wh_retry_strategy").disabled = !retrying;
  }
  updateInterfaceHint();
  updateRuleHint();
  updateHTTPPlaceholder();
}

function populateEditor(task) {
  const source = task?.source ?? {};
  const cf = task?.cloudflare ?? {};
  const wh = task?.webhook ?? {};
  control("name").value = task?.name ?? "";
  control("enabled").checked = task?.enabled ?? true;
  control("ip_version").value = task?.ip_version ?? "ipv4";
  control("interval_seconds").value = task?.interval_seconds ?? 300;
  control("domains").value = (task?.domains ?? []).join("\n");
  control("source_type").value = source.type ?? "http";
  fillInterfaceOptions(source.interface ?? "");
  control("http_urls").value = (source.http_urls ?? []).join("\n");
  fillRuleOptions(source.rule_id ?? "");
  control("provider").value = task?.provider ?? "cloudflare";

  fillAccountOptions(task?.provider === "cloudflare" ? task.account ?? "" : "");
  control("cf_zone_id").value = cf.zone_id ?? "";
  control("cf_ttl").value = cf.ttl || 1;
  control("cf_proxied").checked = Boolean(cf.proxied);
  control("cf_srv_names").value = (cf.srv_names ?? []).join("\n");

  control("wh_url").value = wh.url ?? "";
  control("wh_method").value = wh.method || "POST";
  control("wh_body").value = wh.body ?? "";
  control("wh_bearer_token").value = "";
  control("wh_bearer_token").placeholder = wh.bearer_token_set ? "已设置，留空保留" : "可选";
  byID("wh-clear-token").hidden = !wh.bearer_token_set;
  control("wh_headers").value = "";
  const names = wh.header_names ?? [];
  byID("wh-clear-headers").hidden = names.length === 0;
  setText(byID("wh-header-status"), names.length
    ? "已设置 " + names.join("、") + "。留空保留，新输入会替换现有请求头。"
    : "也可直接填写 Authorization: Bearer …。");
  control("wh_retries").value = wh.retries ?? 0;
  control("wh_retry_interval_seconds").value = wh.retry_interval_seconds || 5;
  control("wh_timeout_seconds").value = wh.timeout_seconds || 8;
  control("wh_retry_strategy").value = wh.retry_strategy || "fixed";
  const statuses = wh.success_statuses;
  control("wh_success_statuses").value = Array.isArray(statuses) ? statuses.join(",") : statuses ?? "";
  control("wh_success_contains").value = wh.success_contains ?? "";
}

function showEditor(task, trigger) {
  if (editorSaving || editor.open) return;
  editorTrigger = trigger;
  form.reset();
  editingID = task?.id ?? null;
  populateEditor(task);
  setText(byID("form-error"), "");
  setText(byID("editor-title"), task ? "编辑任务" : "添加任务");
  formState();
  updateList();
  editor.showModal();
  editor.querySelector(".edit-body").scrollTop = 0;
  control("name").focus();
}

function closeEditor() {
  editingID = null;
  editor.close();
  setText(byID("form-error"), "");
  if (editorTrigger?.isConnected && !editorTrigger.closest("[hidden]")) editorTrigger.focus();
  else byID("new-task").focus();
}

function lines(text) {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function parseHeaders(text) {
  const headers = {};
  const names = new Set();
  for (const line of lines(text)) {
    const separator = line.indexOf(":");
    const name = line.slice(0, separator).trim();
    if (separator < 1 || !name || /\s/.test(name)) throw new Error("请求头格式应为「名称: 值」，每行一项。");
    if (names.has(name.toLowerCase())) throw new Error("请求头名称不能重复。");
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

const domainPattern = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

function taskFromForm() {
  const name = control("name").value.trim();
  if (!name) throw new Error("请输入任务名称。");
  const domains = lines(control("domains").value);
  if (domains.length === 0) throw new Error("请至少填写一个域名。");
  const bad = domains.find((domain) => !domainPattern.test(domain));
  if (bad) throw new Error("域名格式不正确：" + bad);
  if (new Set(domains.map((domain) => domain.toLowerCase())).size !== domains.length) throw new Error("域名不能重复。");
  const interval = Number(control("interval_seconds").value);
  if (!Number.isInteger(interval) || interval < 30 || interval > 86400) throw new Error("检查间隔须为 30 到 86400 秒。");

  const source = { type: control("source_type").value, interface: "", http_urls: [], rule_id: "" };
  if (source.type === "interface") {
    source.interface = control("source_interface").value;
    if (!source.interface) throw new Error("请选择网卡。");
  } else if (source.type === "http") {
    source.http_urls = lines(control("http_urls").value);
    if (source.http_urls.length > 8) throw new Error("最多填写 8 个 HTTP 查询地址。");
    if (source.http_urls.some((url) => !httpURL(url))) throw new Error("HTTP 查询地址须为有效的 http(s) URL。");
  } else {
    source.rule_id = control("source_rule").value;
    if (!source.rule_id) throw new Error("请选择 STUN 规则。");
  }

  const task = {
    name,
    enabled: control("enabled").checked,
    provider: control("provider").value,
    ip_version: control("ip_version").value,
    domains,
    interval_seconds: interval,
    source,
  };
  if (editingID !== null) task.id = editingID;

  if (task.provider === "cloudflare") {
    const ttl = Number(control("cf_ttl").value);
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 86400) throw new Error("TTL 须为 1 到 86400 的整数（1 表示自动）。");
    const cf = {
      zone_id: control("cf_zone_id").value.trim(),
      ttl,
      proxied: control("cf_proxied").checked,
      srv_names: control("cf_srv_names").disabled ? [] : control("cf_srv_names").value.split(/[\s,]+/).map((name) => name.trim()).filter(Boolean),
    };
    task.account = control("cf_account").value;
    if (!task.account) throw new Error(accounts.length ? "请选择 Cloudflare 账号。" : "请先在「DNS 账号」标签页添加 Cloudflare 账号。");
    task.cloudflare = cf;
  } else {
    const url = control("wh_url").value.trim();
    if (!url) throw new Error("请输入 Webhook 请求地址。");
    const probe = url.replace(/#\{[a-z_]+\}/g, "x");
    if (!httpURL(probe)) throw new Error("Webhook 地址须为有效的 http(s) URL。");
    const method = control("wh_method").value;
    const wh = {
      url,
      method,
      body: method === "GET" ? "" : control("wh_body").value,
      timeout_seconds: Number(control("wh_timeout_seconds").value) || 8,
      retries: Number(control("wh_retries").value) || 0,
      retry_interval_seconds: Number(control("wh_retry_interval_seconds").value) || 5,
      retry_strategy: control("wh_retry_strategy").value,
      success_statuses: control("wh_success_statuses").value.trim(),
      success_contains: control("wh_success_contains").value,
    };
    const bearer = control("wh_bearer_token").value.trim().replace(/^Bearer\s+/i, "");
    if (bearer || control("wh_clear_token").checked) wh.bearer_token = bearer;
    const headerText = control("wh_headers").value.trim();
    if (headerText || control("wh_clear_headers").checked) wh.headers = parseHeaders(headerText);
    task.webhook = wh;
  }
  return task;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (editorSaving) return;
  let task;
  try {
    task = taskFromForm();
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
    const view = await request(id === null ? "/api/ddns" : taskPath(id), {
      method: id === null ? "POST" : "PUT",
      body: task,
    });
    if (!view?.task) throw new Error("管理服务没有返回任务。");
    ++readVersion;
    entries.set(view.task.id, view);
    if (id === null) editorTrigger = byID("new-task");
    closeEditor();
    setNotice(id === null ? "已添加任务。" : "已保存任务。");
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
form.addEventListener("input", (event) => {
  if (event.target.name === "wh_retries") formState();
});
byID("new-task").addEventListener("click", (event) => showEditor(null, event.currentTarget));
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

// 供 ddns-accounts.js 复用请求与刷新逻辑。
window.EasyDDNS = { request, refresh, get ready() { return Boolean(token); } };

// 先等功能开关状态：功能关闭时不启动轮询（ui.js 不可用时直接启动）。
(window.EasyUI?.ready ?? Promise.resolve()).then(() => {
  if (!window.EasyUI?.featureOff) poll();
});
