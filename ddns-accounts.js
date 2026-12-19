"use strict";

// 动态域名页的「DNS 账号」标签：列出、添加、修改、验证和删除服务商账号。
// 数据来自 ddns.js 的轮询（ddns:data 事件），请求与刷新复用 window.EasyDDNS。
(() => {
  const byID = (id) => document.getElementById(id);
  const list = byID("account-list");
  const table = byID("account-table");
  const editor = byID("account-editor");
  const form = byID("account-form");
  const saveButton = byID("account-save");
  const providerLabels = { cloudflare: "Cloudflare" };
  const rows = new Map();
  const busy = new Set();

  let accounts = [];
  let loaded = false;
  let editingID = null;
  let saving = false;
  let trigger = null;

  const api = () => window.EasyDDNS;
  const toast = (message, type = "success") => window.EasyUI?.toast(message, { type });
  const accountPath = (id) => "/api/ddns/accounts/" + encodeURIComponent(id);

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  }

  function button(label, action, className) {
    const node = element("button", className, label);
    node.type = "button";
    node.addEventListener("click", action);
    return node;
  }

  function createRow(id) {
    const root = element("tr");
    const name = element("td", "account-name");
    const provider = element("td");
    const credential = element("td");
    const used = element("td");
    const check = button("验证", () => checkAccount(id));
    const edit = button("编辑", (event) => showEditor(id, event.currentTarget));
    const remove = button("删除", (event) => confirmDelete(id, event.currentTarget), "danger");
    const actions = element("td");
    const group = element("div", "row-actions");
    group.append(check, edit, remove);
    actions.append(group);
    root.append(name, provider, credential, used, actions);
    return { root, name, provider, credential, used, check, edit, remove };
  }

  function render() {
    const ready = Boolean(api()?.ready);
    for (const [id, row] of rows) {
      if (!accounts.some((item) => item.id === id)) {
        row.root.remove();
        rows.delete(id);
      }
    }
    let previous = null;
    for (const account of accounts) {
      let row = rows.get(account.id);
      if (!row) {
        row = createRow(account.id);
        rows.set(account.id, row);
      }
      const expected = previous ? previous.nextElementSibling : list.firstElementChild;
      if (expected !== row.root) list.insertBefore(row.root, expected);
      previous = row.root;
      row.name.textContent = account.name;
      row.provider.textContent = providerLabels[account.provider] ?? account.provider;
      row.credential.textContent = account.api_token_set ? "API Token 已保存" : "未设置";
      row.used.textContent = account.tasks ? account.tasks + " 个任务" : "未使用";
      const locked = busy.has(account.id) || !ready;
      row.check.disabled = row.edit.disabled = locked;
      // 被任务引用的账号不能删除，按钮直接说明原因。
      row.remove.disabled = locked || account.tasks > 0;
      row.remove.title = account.tasks > 0 ? "还有任务在使用该账号，不能删除" : "";
      for (const [node, verb] of [[row.check, "验证"], [row.edit, "编辑"], [row.remove, "删除"]]) {
        node.setAttribute("aria-label", verb + "账号「" + account.name + "」");
      }
    }
    table.hidden = accounts.length === 0;
    byID("empty-accounts").hidden = accounts.length !== 0;
    byID("new-account").disabled = !ready;
    byID("account-count").hidden = !loaded;
    byID("account-count").textContent = String(accounts.length);
    const action = byID("empty-account-action");
    action.hidden = !loaded;
    byID("empty-accounts-title").textContent = loaded ? "还没有 DNS 账号" : "正在加载账号";
    byID("empty-accounts-description").textContent = loaded
      ? "添加 Cloudflare 账号后，DDNS 任务里直接选择即可，Token 只需填写一次。" : "";
    saveButton.disabled = saving || !ready;
    byID("account-cancel").disabled = saving;
  }

  document.addEventListener("ddns:data", (event) => {
    accounts = Array.isArray(event.detail?.accounts) ? event.detail.accounts : [];
    loaded = true;
    render();
  });

  /* ---------- 编辑 ---------- */

  function control(name) {
    return form.elements.namedItem(name);
  }

  function showEditor(id, opener) {
    if (saving || editor.open) return;
    const account = id ? accounts.find((item) => item.id === id) : null;
    editingID = account?.id ?? null;
    trigger = opener;
    form.reset();
    byID("account-editor-title").textContent = account ? "编辑账号" : "添加账号";
    control("account_name").value = account?.name ?? (accounts.length ? "" : "Cloudflare");
    control("account_provider").value = account?.provider ?? "cloudflare";
    // 被任务引用时不能改类型，否则这些任务的配置会失效。
    control("account_provider").disabled = Boolean(account?.tasks);
    control("account_token").placeholder = account?.api_token_set ? "已保存，留空保留原 Token" : "需要 Zone:DNS:Edit 权限";
    byID("account-error").textContent = "";
    render();
    editor.showModal();
    control("account_name").focus();
  }

  function closeEditor() {
    editingID = null;
    editor.close();
    if (trigger?.isConnected) trigger.focus();
    else byID("new-account").focus();
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (saving) return;
    const name = control("account_name").value.trim();
    const token = control("account_token").value.trim();
    const error = byID("account-error");
    if (!name) {
      error.textContent = "请输入账号名称。";
      return;
    }
    if (!editingID && !token) {
      error.textContent = "请填写 API Token。";
      return;
    }
    if (/\s/.test(token)) {
      error.textContent = "API Token 不能包含空格。";
      return;
    }
    const body = { name, provider: control("account_provider").value };
    if (token) body.api_token = token;
    const id = editingID;
    saving = true;
    error.textContent = "";
    render();
    try {
      await api().request(id ? accountPath(id) : "/api/ddns/accounts", { method: id ? "PUT" : "POST", body });
      closeEditor();
      toast(id ? (token ? "已保存账号，使用它的任务已用新 Token 重启。" : "已保存账号。") : "已添加账号。");
      await api().refresh();
    } catch (failure) {
      error.textContent = failure.message || "保存失败。";
    } finally {
      saving = false;
      render();
    }
  });

  byID("new-account").addEventListener("click", (event) => showEditor(null, event.currentTarget));
  byID("empty-account-action").addEventListener("click", (event) => showEditor(null, event.currentTarget));
  byID("account-cancel").addEventListener("click", closeEditor);
  editor.addEventListener("cancel", (event) => {
    event.preventDefault();
    if (!saving) closeEditor();
  });

  /* ---------- 验证与删除 ---------- */

  async function withBusy(id, work) {
    if (busy.has(id)) return;
    busy.add(id);
    render();
    try {
      await work();
    } finally {
      busy.delete(id);
      render();
    }
  }

  function checkAccount(id) {
    const account = accounts.find((item) => item.id === id);
    if (!account) return;
    return withBusy(id, async () => {
      try {
        const result = await api().request(accountPath(id) + "/check", { method: "POST", timeout: 25000 });
        const zones = result?.zones ?? [];
        const shown = zones.slice(0, 5).join("、") + (zones.length > 5 ? " 等" : "");
        toast(`「${account.name}」验证通过，可管理 ${zones.length} 个域名：${shown}`);
      } catch (failure) {
        toast(`「${account.name}」验证失败：${failure.message || "请求失败"}`, "error");
      }
    });
  }

  async function confirmDelete(id, opener) {
    const account = accounts.find((item) => item.id === id);
    if (!account) return;
    const ok = await window.EasyUI.confirm({
      title: "删除账号",
      message: `将删除账号「${account.name}」及其保存的 Token，此操作无法撤销。`,
      confirmText: "删除账号",
      cancelText: "取消",
      danger: true,
    });
    if (!ok) {
      if (opener?.isConnected) opener.focus();
      return;
    }
    await withBusy(id, async () => {
      try {
        await api().request(accountPath(id), { method: "DELETE" });
        toast("已删除账号。");
        await api().refresh();
      } catch (failure) {
        toast(failure.message || "删除失败。", "error");
      }
    });
    byID("new-account").focus();
  }

  render();
})();
