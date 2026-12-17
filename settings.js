"use strict";
// 设置页：「功能开关」与「账号」两个标签（标签切换由 ui.js 的 initTabs 负责）。

(() => {
  const byID = (id) => document.getElementById(id);
  const featureList = byID("feature-list");
  const featuresError = byID("features-error");
  const accountForm = byID("account-form");
  const accountSave = byID("account-save");
  const accountStatus = byID("account-status");

  // 功能说明：接口只给名称，这里补一句“开了能做什么”。
  const featureHints = {
    rules: "STUN 穿透与端口转发规则。",
    ddns: "把公网 IP 或穿透映射同步到域名解析。",
    proxy: "按域名把 HTTP/HTTPS 请求转发到内网服务。",
    acme: "自动签发和续期 HTTPS 证书，供反向代理等使用。",
  };
  const featurePages = { rules: "/traversal", ddns: "/ddns", proxy: "/proxy", acme: "/certs" };

  async function readJSON(response, fallback) {
    const data = await response.json().catch(() => null);
    if (response.status === 401) {
      location.assign("/login");
      throw new Error("登录已失效。");
    }
    if (!response.ok) throw new Error(data?.error || fallback);
    return data;
  }

  // ------------------------------------------------------------ 功能开关
  let featuresCsrf = "";

  function renderFeatures(features) {
    featureList.replaceChildren(...features.map((feature) => {
      const item = document.createElement("li");
      item.className = "feature-bar settings-feature";
      const copy = document.createElement("div");
      copy.className = "settings-feature-copy";
      const title = document.createElement("a");
      title.href = featurePages[feature.name] || "/";
      title.textContent = feature.label || feature.name;
      const hint = document.createElement("span");
      hint.className = "help";
      hint.textContent = featureHints[feature.name] || "";
      copy.append(title, hint);
      const state = document.createElement("span");
      state.className = "settings-feature-state";
      state.textContent = feature.enabled ? "已开启" : "已关闭";
      state.classList.toggle("is-off", !feature.enabled);
      const sw = document.createElement("button");
      sw.type = "button";
      sw.className = "feature-switch";
      sw.setAttribute("role", "switch");
      sw.setAttribute("aria-checked", String(feature.enabled));
      sw.setAttribute("aria-label", `${feature.label || feature.name}功能开关`);
      sw.addEventListener("click", () => toggle(feature, sw));
      item.append(copy, state, sw);
      return item;
    }));
  }

  async function loadFeatures() {
    try {
      const data = await readJSON(await fetch("/api/features", { headers: { Accept: "application/json" }, cache: "no-store" }), "无法读取功能列表。");
      featuresCsrf = data.csrf || "";
      renderFeatures(Array.isArray(data.features) ? data.features : []);
      featuresError.textContent = "";
    } catch (failure) {
      featuresError.textContent = failure.message || "无法读取功能列表。";
    }
  }

  async function toggle(feature, sw) {
    sw.disabled = true;
    featuresError.textContent = "";
    try {
      await readJSON(await fetch(`/api/features/${encodeURIComponent(feature.name)}`, {
        method: "PUT",
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": featuresCsrf },
        body: JSON.stringify({ enabled: !feature.enabled }),
      }), "切换失败，请重试。");
      // 侧边栏状态点等依赖 ui.js 的功能缓存，整页刷新最简单可靠（hash 会保留所在标签）。
      try {
        localStorage.removeItem("easypanel.features");
      } catch {
        // 忽略
      }
      location.reload();
    } catch (failure) {
      featuresError.textContent = failure.message || "切换失败，请重试。";
      sw.disabled = false;
    }
  }

  // ------------------------------------------------------------ 账号
  let accountCsrf = "";
  let savedUsername = "";

  const field = (name) => accountForm.elements.namedItem(name);

  function setStatus(message, isError = false) {
    accountStatus.textContent = message;
    accountStatus.classList.toggle("is-error", isError);
  }

  async function loadAccount() {
    try {
      const data = await readJSON(await fetch("/api/account", { headers: { Accept: "application/json" }, cache: "no-store" }), "无法读取账号信息。");
      accountCsrf = data.csrf || "";
      savedUsername = data.username || "";
      field("username").value = savedUsername;
      if (!data.editable) {
        for (const input of accountForm.querySelectorAll("input")) input.disabled = true;
        byID("account-note").textContent = "当前运行方式不支持在网页修改账号，请修改启动环境变量后重启。";
        return;
      }
      accountSave.disabled = false;
    } catch (failure) {
      setStatus(failure.message || "无法读取账号信息。", true);
    }
  }

  accountForm.addEventListener("input", () => setStatus(""));
  accountForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = field("username").value.trim();
    const newPassword = field("new_password").value;
    if (!username) return setStatus("请填写账号。", true);
    if (!field("current_password").value) return setStatus("请填写当前密码。", true);
    if (newPassword !== field("confirm_password").value) return setStatus("两次输入的新密码不一致。", true);
    if (newPassword && [...newPassword].length < 6) return setStatus("新密码至少 6 个字符。", true);
    if (!newPassword && username === savedUsername) return setStatus("账号和密码都没有变化。", true);
    accountSave.disabled = true;
    setStatus("正在保存…");
    try {
      const data = await readJSON(await fetch("/api/account", {
        method: "PUT",
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": accountCsrf },
        body: JSON.stringify({ username, new_password: newPassword, current_password: field("current_password").value }),
      }), "保存失败，请重试。");
      savedUsername = data?.username || username;
      for (const name of ["new_password", "confirm_password", "current_password"]) field(name).value = "";
      setStatus("已保存，新的账号和密码立即生效。");
      // 服务端已换发新会话，CSRF 随之改变：重新读取。
      await loadAccount();
    } catch (failure) {
      setStatus(failure.message || "保存失败，请重试。", true);
    } finally {
      accountSave.disabled = false;
    }
  });

  loadFeatures();
  loadAccount();
})();
