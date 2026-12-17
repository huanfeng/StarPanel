// STUN 服务器设置：嵌在 STUN 穿透页的「设置」标签里，与 rules.js 同页，用 IIFE 隔离顶层名称。
// 每个协议一个文本框，一行一个服务器，从上到下优先；与内置默认列表相同时保存为空，继续跟随内置默认值。
(() => {
const byID = (id) => document.getElementById(id);
const protocols = ["tcp", "udp"];
const form = byID("stun-settings");
const save = byID("stun-save");
const retry = byID("stun-retry");
const toast = (message, isError = false) => window.EasyUI?.toast(message, { type: isError ? "error" : "success" });

const panels = Object.fromEntries(protocols.map((protocol) => [protocol, {
  fields: byID(`${protocol}-settings`),
  textarea: byID(`${protocol}-servers`),
  source: byID(`${protocol}-source`),
  reset: byID(`${protocol}-default`),
  fetch: byID(`${protocol}-fetch`),
}]));

let snapshot;
let pending = false;

const lines = (text) => text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
const builtin = (protocol) => snapshot?.[`builtin_${protocol}_servers`] ?? [];
const saved = (protocol) => snapshot?.[`effective_${protocol}_servers`] ?? [];
const sameList = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);

function parseEndpoint(raw) {
  const match = /^(\[[^\]\s]+\]|[^/\s:]+):(\d+)$/.exec(raw);
  return Boolean(match) && Number(match[2]) >= 1 && Number(match[2]) <= 65535;
}

// 文本框为空也视为默认列表：保存后后端同样回落到内置默认值。
function draftList(protocol) {
  const list = lines(panels[protocol].textarea.value);
  return list.length === 0 || sameList(list, builtin(protocol)) ? [] : list;
}

function dirty() {
  if (!snapshot) return false;
  return protocols.some((protocol) => !sameList(draftList(protocol), snapshot[`${protocol}_servers`] ?? []));
}

function syncControls() {
  const ready = Boolean(snapshot) && !pending;
  save.disabled = !ready || !dirty();
  for (const protocol of protocols) {
    const panel = panels[protocol];
    panel.fields.disabled = !snapshot;
    panel.reset.disabled = !ready || sameList(lines(panel.textarea.value), builtin(protocol));
    panel.fetch.disabled = !ready;
    const custom = draftList(protocol).length > 0;
    panel.source.textContent = custom ? `自定义 · ${lines(panel.textarea.value).length} 个` : `默认列表 · ${builtin(protocol).length} 个`;
    panel.source.dataset.custom = custom ? "true" : "false";
  }
}

function updateSnapshot(data) {
  snapshot = data;
  for (const protocol of protocols) panels[protocol].textarea.value = saved(protocol).join("\n");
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

async function run(action) {
  if (pending) return;
  pending = true;
  syncControls();
  try {
    await action();
  } catch (error) {
    toast(error.message || "操作失败，请重试。", true);
  } finally {
    pending = false;
    syncControls();
  }
}

async function load() {
  await run(async () => {
    retry.hidden = true;
    try {
      updateSnapshot(await request("GET", "/api/stun"));
    } catch (error) {
      retry.hidden = false;
      throw error;
    }
  });
}

function validate(protocol) {
  const rows = panels[protocol].textarea.value.split(/\r?\n/);
  const bad = rows.findIndex((line) => line.trim() && !parseEndpoint(line.trim()));
  if (bad < 0) return true;
  toast(`${protocol.toUpperCase()} 服务器第 ${bad + 1} 行需要有效的「主机:端口」。`, true);
  panels[protocol].textarea.focus();
  return false;
}

form.addEventListener("input", syncControls);
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (save.disabled || !protocols.every(validate)) return;
  await run(async () => {
    updateSnapshot(await request("PUT", "/api/stun", {tcp_servers: draftList("tcp"), udp_servers: draftList("udp")}));
    toast("已保存 STUN 服务器设置。");
  });
});

for (const protocol of protocols) {
  const panel = panels[protocol];
  const label = protocol.toUpperCase();
  panel.reset.addEventListener("click", () => {
    panel.textarea.value = builtin(protocol).join("\n");
    syncControls();
    toast(`已填入 ${label} 默认列表，保存后生效。`);
  });
  panel.fetch.addEventListener("click", () => run(async () => {
    const data = await request("POST", `/api/stun/${protocol}/fetch`);
    panel.textarea.value = (data?.servers ?? []).join("\n");
    toast(`已导入 ${data?.servers?.length ?? 0} 个 ${label} 服务器，确认后点「保存设置」。`);
  }));
}

retry.addEventListener("click", load);
load();
})();
