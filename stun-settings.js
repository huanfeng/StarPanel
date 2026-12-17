// STUN 服务器设置：嵌在 STUN 穿透页的「设置」标签里，与 rules.js 同页，用 IIFE 隔离顶层名称。
(() => {
const byID = (id) => document.getElementById(id);
const protocols = ["tcp", "udp"];
const form = byID("stun-settings");
const save = byID("stun-save");
const retry = byID("stun-retry");
// 嵌在 STUN 穿透页时与规则共用页头的连接状态，这里用一个不挂载的占位元素。
const connection = byID("stun-connection") ?? document.createElement("p");
const notice = byID("stun-notice");
const problem = byID("stun-error");
const timeFormat = new Intl.DateTimeFormat("zh-CN", {dateStyle: "medium", timeStyle: "short"});

const panels = Object.fromEntries(protocols.map((protocol) => [protocol, {
  fields: byID(`${protocol}-settings`),
  textarea: byID(`${protocol}-servers`),
  url: byID(`${protocol}-feed-url`),
  count: byID(`${protocol}-count`),
  refresh: byID(`${protocol}-refresh`),
  effective: byID(`${protocol}-effective`),
  source: byID(`${protocol}-source`),
  feedResult: byID(`${protocol}-feed-result`),
  feedSource: byID(`${protocol}-feed-source`),
  policy: byID(`${protocol}-policy`),
  selection: byID(`${protocol}-selection`),
  order: byID(`${protocol}-active`),
  empty: byID(`${protocol}-active-empty`),
  candidates: byID(`${protocol}-candidate`),
  add: byID(`${protocol}-add`),
  active: null,
}]));

let snapshot;
let pending = false;

function persistedConfig() {
  const config = {};
  for (const protocol of protocols) {
    config[`${protocol}_manual`] = snapshot[`${protocol}_manual`] ?? (snapshot[`${protocol}_servers`] ?? []).join("\n");
    config[`${protocol}_active`] = snapshot[`${protocol}_active`] ?? null;
    config[`${protocol}_feed_url`] = snapshot[`${protocol}_feed_url`] ?? "";
  }
  return config;
}

function draftConfig() {
  const stored = persistedConfig();
  const draft = {};
  for (const protocol of protocols) {
    const panel = panels[protocol];
    const manual = stored[`${protocol}_manual`];
    // A textarea normalizes line endings. Keep saved text intact if it was not edited.
    draft[`${protocol}_manual`] = panel.textarea.value === manual.replace(/\r\n?/g, "\n") ? manual : panel.textarea.value;
    draft[`${protocol}_active`] = panel.policy.value === "custom" ? panel.active : null;
    draft[`${protocol}_feed_url`] = panel.url.value.trim();
  }
  return draft;
}

function parseEndpoint(raw) {
  const match = /^(\[[^\]\s]+\]|[^/\s:]+):(\d+)$/.exec(raw);
  if (!match || raw.length > 261) return "";
  const port = Number(match[2]);
  if (port < 1 || port > 65535) return "";
  let host = match[1].toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[")) {
    try {
      host = new URL("http://" + host).hostname;
    } catch {
      return "";
    }
  }
  return host + ":" + port;
}

function manualEndpoints(panel) {
  return [...new Set(panel.textarea.value.split("\n").map((entry) => parseEndpoint(entry.trim())).filter(Boolean))];
}

function candidateGroups(protocol) {
  return [
    ["手动服务器", manualEndpoints(panels[protocol])],
    ["远程列表", snapshot[`${protocol}_feed`]?.servers ?? []],
    ["内置服务器", snapshot[`builtin_${protocol}_servers`] ?? []],
  ];
}

function renderCandidates(protocol) {
  const panel = panels[protocol];
  const previous = panel.candidates.value;
  const seen = new Set(panel.active ?? []);
  const choices = document.createDocumentFragment();
  let available = false;
  for (const [label, servers] of candidateGroups(protocol)) {
    const group = document.createElement("optgroup");
    group.label = label;
    for (const endpoint of servers) {
      if (seen.has(endpoint)) continue;
      seen.add(endpoint);
      group.append(new Option(endpoint, endpoint));
    }
    if (group.children.length > 0) {
      available = true;
      choices.append(group);
    }
  }
  const prompt = new Option(available ? "选择服务器" : "没有可加入的服务器", "");
  panel.candidates.replaceChildren(prompt, choices);
  panel.candidates.value = Array.from(panel.candidates.options).some((option) => option.value === previous) ? previous : "";
  panel.candidates.disabled = !available;
}

function renderPriority(protocol) {
  const panel = panels[protocol];
  const list = panel.active ?? [];
  panel.selection.hidden = panel.policy.value !== "custom";
  panel.empty.hidden = list.length > 0;
  const items = document.createDocumentFragment();
  for (const [index, endpoint] of list.entries()) {
    const row = document.createElement("li");
    const number = document.createElement("span");
    number.className = "stun-position";
    number.textContent = index + 1;
    number.setAttribute("aria-hidden", "true");
    const label = document.createElement("span");
    label.className = "mono";
    label.textContent = endpoint;
    const actions = document.createElement("div");
    actions.className = "stun-order-actions";
    for (const [action, icon, description, disabled] of [
      ["up", "↑", "上移", index === 0],
      ["down", "↓", "下移", index === list.length - 1],
      ["remove", "×", "停用", false],
    ]) {
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.action = action;
      button.dataset.index = String(index);
      button.disabled = disabled;
      button.textContent = icon;
      button.title = description;
      button.setAttribute("aria-label", description + " " + endpoint);
      actions.append(button);
    }
    row.append(number, label, actions);
    items.append(row);
  }
  const scrollTop = panel.order.scrollTop;
  panel.order.replaceChildren(items);
  panel.order.scrollTop = scrollTop;
}

function syncControls() {
  for (const panel of Object.values(panels)) {
    panel.fields.disabled = !snapshot || pending;
    const count = panel.textarea.value.split("\n").filter((line) => line.trim()).length;
    panel.count.textContent = `${count} 个条目`;
    panel.add.disabled = !panel.candidates.value;
  }
  save.disabled = !snapshot || pending || JSON.stringify(draftConfig()) === JSON.stringify(persistedConfig());
  retry.disabled = pending;
}

function renderProtocol(protocol) {
  const panel = panels[protocol];
  const feed = snapshot[`${protocol}_feed`] ?? {};
  const downloaded = feed.servers ?? [];
  const effective = snapshot[`effective_${protocol}_servers`] ?? [];
  const selected = snapshot[`${protocol}_active`];
  const storedManual = snapshot[`${protocol}_manual`];
  if (Array.isArray(selected)) panel.source.textContent = selected.length ? "自选服务器" : "已停用";
  else if (storedManual?.trim() || snapshot[`${protocol}_servers`]?.length) panel.source.textContent = "手动服务器";
  else panel.source.textContent = downloaded.length ? "远程列表" : "内置服务器";
  const nodes = document.createDocumentFragment();
  for (const endpoint of effective) {
    const item = document.createElement("li");
    item.textContent = endpoint;
    nodes.append(item);
  }
  if (effective.length === 0) {
    const item = document.createElement("li");
    item.textContent = "暂无可用服务器";
    nodes.append(item);
  }
  panel.effective.replaceChildren(nodes);

  const updatedAt = new Date(feed.updated_at);
  const summary = downloaded.length ? [`上次成功获取 ${downloaded.length} 个服务器`] : ["尚未获取远程列表"];
  if (downloaded.length && Number.isFinite(updatedAt.getTime())) summary.push(timeFormat.format(updatedAt));
  panel.feedResult.textContent = summary.join(" · ");
  panel.feedSource.hidden = !feed.url;
  panel.feedSource.textContent = feed.url ? `来源 ${feed.url}` : "";
  renderCandidates(protocol);
  renderPriority(protocol);
}

function updateSnapshot(data, writeFields = false) {
  if (!data || typeof data.csrf !== "string" || !data.csrf) throw new Error("管理服务没有返回 STUN 设置。");
  snapshot = data;
  const config = persistedConfig();
  for (const protocol of protocols) {
    if (writeFields) {
      const panel = panels[protocol];
      const active = config[`${protocol}_active`];
      panel.textarea.value = config[`${protocol}_manual`];
      panel.url.value = config[`${protocol}_feed_url`];
      panel.active = active === null ? null : [...active];
      panel.policy.value = active === null ? "auto" : "custom";
    }
    renderProtocol(protocol);
  }
  connection.dataset.state = "live";
  connection.textContent = "本机服务";
  syncControls();
}

async function request(method, path, body) {
  const headers = {Accept: "application/json"};
  if (method !== "GET") headers["X-CSRF-Token"] = snapshot.csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method,
    headers,
    cache: "no-store",
    signal: AbortSignal.timeout(15000),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(data?.error || `请求失败（HTTP ${response.status}）。`);
  return data;
}

async function run(button, action) {
  if (pending) return;
  const hadFocus = document.activeElement === button;
  pending = true;
  notice.textContent = "";
  problem.textContent = "";
  syncControls();
  try {
    await action();
  } catch (error) {
    notice.textContent = "";
    problem.textContent = error.message || "操作失败，请重试。";
  } finally {
    pending = false;
    syncControls();
    if (hadFocus && document.activeElement === document.body && !button.hidden && !button.disabled) button.focus();
  }
}

async function load() {
  await run(retry, async () => {
    retry.hidden = true;
    try {
      updateSnapshot(await request("GET", "/api/stun"), true);
    } catch (error) {
      connection.dataset.state = "offline";
      connection.textContent = "暂未连接";
      retry.hidden = false;
      throw error;
    }
  });
}

function validFeedURL(raw) {
  if (!raw) return true;
  try {
    const url = new URL(raw);
    return url.protocol === "https:" && url.hostname && !url.username && !url.password && !raw.includes("#");
  } catch {
    return false;
  }
}

function validateURL(protocol, raw) {
  if (validFeedURL(raw)) return true;
  problem.textContent = `${protocol.toUpperCase()} 列表地址必须使用 HTTPS，且不能包含账号密码或片段。`;
  panels[protocol].url.focus();
  return false;
}

function validateServers(protocol, manual) {
  const bad = manual.split(/\r?\n/).findIndex((line) => line.trim() && !parseEndpoint(line.trim()));
  if (bad < 0) return true;
  problem.textContent = `${protocol.toUpperCase()} 手动服务器第 ${bad + 1} 行需要有效的主机:端口。`;
  panels[protocol].textarea.focus();
  return false;
}

form.addEventListener("input", syncControls);
form.addEventListener("change", syncControls);
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (save.disabled) return;
  notice.textContent = "";
  problem.textContent = "";
  const draft = draftConfig();
  for (const protocol of protocols) {
    if (!validateServers(protocol, draft[`${protocol}_manual`]) || !validateURL(protocol, draft[`${protocol}_feed_url`])) return;
  }
  await run(save, async () => {
    updateSnapshot(await request("PUT", "/api/stun", draft), true);
    notice.textContent = "已保存 STUN 服务器设置。";
  });
});

for (const protocol of protocols) {
  const panel = panels[protocol];
  const label = protocol.toUpperCase();
  const configKey = `${protocol}_feed_url`;
  panel.textarea.addEventListener("input", () => renderCandidates(protocol));
  panel.policy.addEventListener("change", () => {
    if (panel.policy.value === "custom" && panel.active === null) {
      panel.active = [...(snapshot[`effective_${protocol}_servers`] ?? [])];
    }
    renderCandidates(protocol);
    renderPriority(protocol);
  });
  panel.refresh.addEventListener("click", async () => {
    const url = panel.url.value.trim();
    if (!validateURL(protocol, url)) {
      notice.textContent = "";
      return;
    }
    await run(panel.refresh, async () => {
      const config = persistedConfig();
      const sourceChanged = url !== config[configKey];
      if (sourceChanged) {
        updateSnapshot(await request("PUT", "/api/stun", {...config, [configKey]: url}));
        panel.url.value = snapshot[configKey] ?? "";
      }
      notice.textContent = `正在获取 ${label} STUN 列表…`;
      try {
        updateSnapshot(await request("POST", `/api/stun/${protocol}/refresh`));
      } catch (error) {
        throw new Error(`${sourceChanged ? "来源地址已保存。" : ""}${error.message}`);
      }
      notice.textContent = `已获取并保存 ${label} STUN 列表。`;
    });
  });
  panel.add.addEventListener("click", () => {
    if (panel.add.disabled) return;
    panel.active.push(panel.candidates.value);
    problem.textContent = "";
    notice.textContent = `已加入 ${label} 启用列表，保存后生效。`;
    renderCandidates(protocol);
    renderPriority(protocol);
    if (panel.candidates.disabled) panel.order.lastElementChild.querySelector('button[data-action="remove"]').focus();
    else panel.candidates.focus();
    syncControls();
  });
  panel.order.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const index = Number(button.dataset.index);
    const action = button.dataset.action;
    const [endpoint] = panel.active.splice(index, 1);
    const newIndex = action === "up" ? index - 1 : action === "down" ? index + 1 : index;
    if (action !== "remove") panel.active.splice(newIndex, 0, endpoint);
    renderCandidates(protocol);
    renderPriority(protocol);
    const row = panel.order.children[Math.min(newIndex, panel.active.length - 1)];
    const next = row?.querySelector(`button[data-action="${action}"]:not(:disabled)`) ?? row?.querySelector("button:not(:disabled)") ?? panel.candidates;
    next.focus();
    syncControls();
  });
}

retry.addEventListener("click", load);
load();
})();
