// EasyPanel 共享界面脚本：自绘下拉列表、退出气泡确认、EasyUI.confirm。
// 渐进增强：脚本不可用时，原生 <select> 与 /logout 链接仍可正常工作。
(() => {
  "use strict";
  if (window.EasyUI) return;

  // ---------------------------------------------------------------- 通用
  const clamp = (value, min, max) => Math.min(Math.max(value, min), max);
  let uid = 0;
  const nextId = (prefix) => `${prefix}-${++uid}`;

  /** 把 position:fixed 元素放到 left/top，并修正祖先 transform 造成的偏移。 */
  function placeFixed(element, left, top) {
    element.style.left = `${left}px`;
    element.style.top = `${top}px`;
    const rect = element.getBoundingClientRect();
    const dx = rect.left - left;
    const dy = rect.top - top;
    if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) {
      element.style.left = `${left - dx}px`;
      element.style.top = `${top - dy}px`;
    }
  }

  // ---------------------------------------------------------------- 自绘 Select
  const proto = HTMLSelectElement.prototype;
  const protoValue = Object.getOwnPropertyDescriptor(proto, "value");
  const protoIndex = Object.getOwnPropertyDescriptor(proto, "selectedIndex");
  const protoDisabled = Object.getOwnPropertyDescriptor(proto, "disabled");

  const instances = new WeakMap();
  let openInstance = null;

  function optionLabel(option) {
    return option.label || option.text || "";
  }

  class SelectUI {
    constructor(select) {
      this.select = select;
      this.id = nextId("ui-select");
      this.popup = null;
      this.items = [];
      this.active = null;
      this.buffer = "";
      this.bufferTimer = 0;

      const button = document.createElement("button");
      button.type = "button";
      button.className = "ui-select-btn";
      button.setAttribute("role", "combobox");
      button.setAttribute("aria-haspopup", "listbox");
      button.setAttribute("aria-expanded", "false");
      button.setAttribute("aria-controls", `${this.id}-list`);
      this.value = document.createElement("span");
      this.value.className = "ui-select-value";
      const caret = document.createElement("span");
      caret.className = "ui-select-caret";
      caret.setAttribute("aria-hidden", "true");
      button.append(this.value, caret);
      this.button = button;

      select.classList.add("ui-select-native");
      select.tabIndex = -1;
      select.setAttribute("aria-hidden", "true");
      select.after(button);

      button.addEventListener("click", () => (openInstance === this ? this.close() : this.open()));
      button.addEventListener("keydown", (event) => this.onKey(event));
      button.addEventListener("keyup", (event) => {
        if (event.key === " ") event.preventDefault();
      });
      button.addEventListener("focusout", () => this.close());
      select.addEventListener("focus", () => {
        if (!button.disabled) button.focus();
      });

      this.watch();
      this.install();
      this.refresh();
    }

    /** 用实例级属性包装 value / selectedIndex / disabled，使程序化赋值同步到自绘界面。 */
    install() {
      const select = this.select;
      const refresh = () => this.refresh();
      for (const [name, descriptor] of [["value", protoValue], ["selectedIndex", protoIndex], ["disabled", protoDisabled]]) {
        Object.defineProperty(select, name, {
          configurable: true,
          enumerable: true,
          get() {
            return descriptor.get.call(this);
          },
          set(next) {
            descriptor.set.call(this, next);
            refresh();
          },
        });
      }
    }

    watch() {
      this.observer = new MutationObserver(() => this.refresh());
      this.observer.observe(this.select, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ["disabled", "hidden", "selected", "label", "value", "aria-label", "aria-labelledby", "aria-describedby", "title", "required"],
      });
    }

    get disabled() {
      return this.select.matches(":disabled");
    }

    labelText() {
      const labels = [];
      for (const label of this.select.labels ?? []) {
        const clone = label.cloneNode(true);
        for (const node of clone.querySelectorAll("select, button, .ui-select-popup, input, textarea")) node.remove();
        const text = clone.textContent.replace(/\s+/g, " ").trim();
        if (text) labels.push(text);
      }
      return labels.join(" ");
    }

    refresh() {
      const { select, button } = this;
      if (!select.isConnected) {
        this.close();
        return;
      }
      if (button.previousSibling !== select) select.after(button);
      const selected = select.options[protoIndex.get.call(select)];
      const text = selected ? optionLabel(selected) : "";
      this.value.textContent = text;
      button.classList.toggle("is-placeholder", !selected || selected.value === "");
      button.disabled = this.disabled;
      button.hidden = select.hidden;
      for (const name of ["aria-describedby", "title"]) {
        const value = select.getAttribute(name);
        if (value === null) button.removeAttribute(name);
        else button.setAttribute(name, value);
      }
      const labelledby = select.getAttribute("aria-labelledby");
      const label = select.getAttribute("aria-label") || this.labelText();
      if (labelledby) button.setAttribute("aria-labelledby", labelledby);
      else button.removeAttribute("aria-labelledby");
      if (label) button.setAttribute("aria-label", label);
      else button.removeAttribute("aria-label");
      if (select.required) button.setAttribute("aria-required", "true");
      else button.removeAttribute("aria-required");
      if (openInstance === this) {
        if (button.disabled || button.hidden) this.close();
        else {
          this.renderItems();
          this.position();
        }
      }
    }

    // -------- 弹出层
    rows() {
      const rows = [];
      for (const child of this.select.children) {
        if (child.tagName === "OPTION") rows.push({ option: child });
        else if (child.tagName === "OPTGROUP") {
          rows.push({ group: child.label });
          for (const option of child.children) {
            if (option.tagName === "OPTION") rows.push({ option, disabled: child.disabled });
          }
        }
      }
      return rows;
    }

    open() {
      if (this.disabled || this.button.hidden || !this.select.isConnected) return;
      openInstance?.close();
      const popup = document.createElement("ul");
      popup.className = "ui-select-popup";
      popup.id = `${this.id}-list`;
      popup.setAttribute("role", "listbox");
      const name = this.button.getAttribute("aria-label");
      if (name) popup.setAttribute("aria-label", name);
      popup.addEventListener("mousedown", (event) => event.preventDefault());
      this.popup = popup;
      (this.button.closest("dialog") ?? document.body).append(popup);
      openInstance = this;
      this.button.setAttribute("aria-expanded", "true");
      const selected = this.select.options[protoIndex.get.call(this.select)];
      this.active = null;
      this.renderItems(selected);
      this.position();
      this.reveal();
    }

    close() {
      if (openInstance !== this) return;
      openInstance = null;
      this.popup?.remove();
      this.popup = null;
      this.items = [];
      this.active = null;
      this.button.setAttribute("aria-expanded", "false");
      this.button.removeAttribute("aria-activedescendant");
    }

    renderItems(preferred) {
      const previous = preferred ?? this.active?.option;
      const selected = this.select.options[protoIndex.get.call(this.select)];
      const fragment = document.createDocumentFragment();
      this.items = [];
      let index = 0;
      for (const row of this.rows()) {
        const li = document.createElement("li");
        if (row.group !== undefined) {
          li.className = "ui-select-group";
          li.setAttribute("role", "presentation");
          li.textContent = row.group;
          fragment.append(li);
          continue;
        }
        const { option } = row;
        if (option.hidden) continue;
        li.className = "ui-select-option";
        li.id = `${this.id}-o${index++}`;
        li.setAttribute("role", "option");
        li.textContent = optionLabel(option);
        const disabled = option.disabled || row.disabled;
        if (disabled) li.setAttribute("aria-disabled", "true");
        li.setAttribute("aria-selected", String(option === selected));
        const item = { li, option, disabled };
        li.addEventListener("mousemove", () => {
          if (!disabled && this.active !== item) this.setActive(item, false);
        });
        li.addEventListener("click", () => {
          if (disabled) return;
          this.choose(option);
          this.close();
        });
        this.items.push(item);
        fragment.append(li);
      }
      this.popup.replaceChildren(fragment);
      const enabled = this.items.filter((item) => !item.disabled);
      const target = this.items.find((item) => item.option === previous && !item.disabled) ?? enabled[0] ?? null;
      this.active = null;
      this.setActive(target, false);
    }

    setActive(item, scroll = true) {
      this.active?.li.classList.remove("is-active");
      this.active = item;
      if (!item) {
        this.button.removeAttribute("aria-activedescendant");
        return;
      }
      item.li.classList.add("is-active");
      this.button.setAttribute("aria-activedescendant", item.li.id);
      if (scroll) this.reveal();
    }

    reveal() {
      const { popup, active } = this;
      if (!popup || !active) return;
      const top = active.li.offsetTop;
      const bottom = top + active.li.offsetHeight;
      if (top < popup.scrollTop) popup.scrollTop = top - 4;
      else if (bottom > popup.scrollTop + popup.clientHeight) popup.scrollTop = bottom - popup.clientHeight + 4;
    }

    position() {
      const { popup, button } = this;
      if (!popup) return;
      const rect = button.getBoundingClientRect();
      const vw = document.documentElement.clientWidth;
      const vh = window.innerHeight;
      if (rect.bottom < 0 || rect.top > vh || rect.right < 0 || rect.left > vw) {
        this.close();
        return;
      }
      const margin = 8;
      popup.style.maxHeight = "none";
      popup.style.minWidth = `${rect.width}px`;
      popup.style.maxWidth = `${Math.max(rect.width, Math.min(440, vw - margin * 2))}px`;
      const natural = popup.offsetHeight;
      const below = vh - rect.bottom - margin - 4;
      const above = rect.top - margin - 4;
      const flip = natural > below && above > below;
      const height = Math.min(natural, Math.max(flip ? above : below, 96), 320);
      popup.style.maxHeight = `${height}px`;
      popup.dataset.side = flip ? "top" : "bottom";
      const width = popup.offsetWidth;
      const left = clamp(rect.left, margin, Math.max(margin, vw - width - margin));
      const top = flip ? rect.top - height - 4 : rect.bottom + 4;
      placeFixed(popup, left, top);
    }

    choose(option) {
      if (!option || option.disabled || option.parentElement?.disabled) return;
      const changed = protoIndex.get.call(this.select) !== option.index;
      protoIndex.set.call(this.select, option.index);
      this.refresh();
      if (changed) {
        this.select.dispatchEvent(new Event("input", { bubbles: true }));
        this.select.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }

    enabledOptions() {
      return [...this.select.options].filter((option) => !option.disabled && !option.hidden && !option.parentElement?.disabled);
    }

    move(step) {
      const enabled = this.items.filter((item) => !item.disabled);
      if (enabled.length === 0) return;
      const at = enabled.indexOf(this.active);
      const next = clamp(at < 0 ? 0 : at + step, 0, enabled.length - 1);
      this.setActive(enabled[next]);
    }

    typeahead(character) {
      clearTimeout(this.bufferTimer);
      this.bufferTimer = setTimeout(() => (this.buffer = ""), 700);
      this.buffer += character.toLowerCase();
      const repeated = [...this.buffer].every((c) => c === this.buffer[0]);
      const needle = repeated ? this.buffer[0] : this.buffer;
      const open = openInstance === this;
      const options = open ? this.items.filter((item) => !item.disabled).map((item) => item.option) : this.enabledOptions();
      if (options.length === 0) return;
      const current = open ? this.active?.option : this.select.options[protoIndex.get.call(this.select)];
      const from = options.indexOf(current);
      const start = repeated ? from + 1 : Math.max(from, 0);
      for (let i = 0; i < options.length; i++) {
        const option = options[(start + i) % options.length];
        if (optionLabel(option).toLowerCase().startsWith(needle)) {
          if (open) this.setActive(this.items.find((item) => item.option === option));
          else this.choose(option);
          return;
        }
      }
    }

    onKey(event) {
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      const key = event.key;
      if (openInstance !== this) {
        if (key === "Enter" || key === " " || key === "ArrowDown" || key === "ArrowUp") {
          event.preventDefault();
          this.open();
        } else if (key.length === 1) {
          event.preventDefault();
          this.typeahead(key);
        }
        return;
      }
      switch (key) {
        case "ArrowDown": this.move(1); break;
        case "ArrowUp": this.move(-1); break;
        case "PageDown": this.move(8); break;
        case "PageUp": this.move(-8); break;
        case "Home": this.move(-Infinity); break;
        case "End": this.move(Infinity); break;
        case "Enter":
        case " ":
          if (key === " " && this.buffer) {
            this.typeahead(key);
            break;
          }
          if (this.active) this.choose(this.active.option);
          this.close();
          break;
        case "Escape": this.close(); break;
        case "Tab": this.close(); return;
        default:
          if (key.length === 1) this.typeahead(key);
          return;
      }
      event.preventDefault();
    }
  }

  function enhance(select) {
    if (instances.has(select)) {
      instances.get(select).refresh();
      return;
    }
    if (select.multiple || select.size > 1) return;
    // cloneNode 带来的残留自绘按钮：先清掉，避免重复。
    if (select.classList.contains("ui-select-native") && select.nextElementSibling?.classList.contains("ui-select-btn")) {
      select.nextElementSibling.remove();
    }
    instances.set(select, new SelectUI(select));
  }

  function enhanceWithin(root) {
    if (root.nodeType !== Node.ELEMENT_NODE) return;
    if (root.tagName === "SELECT") enhance(root);
    for (const select of root.querySelectorAll("select")) enhance(select);
  }

  function releaseWithin(root) {
    if (root.nodeType !== Node.ELEMENT_NODE) return;
    const selects = root.tagName === "SELECT" ? [root] : [];
    selects.push(...root.querySelectorAll("select"));
    for (const select of selects) {
      const instance = instances.get(select);
      if (!instance) continue;
      instance.close();
      instance.button.remove();
    }
  }

  // 全局监听：外部点击、滚动、缩放、Esc、表单重置。
  document.addEventListener("pointerdown", (event) => {
    if (!openInstance) return;
    const target = event.target;
    if (openInstance.popup?.contains(target) || openInstance.button.contains(target)) return;
    openInstance.close();
  }, true);
  window.addEventListener("scroll", (event) => {
    if (!openInstance) return;
    if (openInstance.popup?.contains(event.target)) return;
    openInstance.position();
  }, true);
  window.addEventListener("resize", () => openInstance?.position());
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if (openInstance) {
      event.preventDefault();
      event.stopPropagation();
      openInstance.close();
    } else if (bubble) {
      event.preventDefault();
      event.stopPropagation();
      closeBubble();
    }
  }, true);
  // 打开着的弹层吃掉 Esc，避免外层 <dialog> 随之关闭。
  document.addEventListener("cancel", (event) => {
    if (openInstance || bubble) event.preventDefault();
  }, true);
  document.addEventListener("reset", (event) => {
    const form = event.target;
    setTimeout(() => {
      for (const element of form.elements ?? []) instances.get(element)?.refresh();
    }, 0);
  });
  window.addEventListener("pageshow", () => {
    for (const select of document.querySelectorAll("select")) instances.get(select)?.refresh();
  });

  // ---------------------------------------------------------------- 退出气泡
  let bubble = null;
  let bubbleTrigger = null;

  function positionBubble() {
    if (!bubble || !bubbleTrigger) return;
    const rect = bubbleTrigger.getBoundingClientRect();
    const vw = document.documentElement.clientWidth;
    const vh = window.innerHeight;
    const margin = 8;
    const gap = 10;
    bubble.style.maxWidth = `${vw - margin * 2}px`;
    const width = bubble.offsetWidth;
    const height = bubble.offsetHeight;
    const fitsTop = rect.top - height - gap >= margin;
    const fitsBottom = rect.bottom + height + gap <= vh - margin;
    const side = fitsTop && (rect.top > vh / 2 || !fitsBottom) ? "top" : "bottom";
    const left = clamp(rect.left, margin, Math.max(margin, vw - width - margin));
    const top = clamp(side === "top" ? rect.top - height - gap : rect.bottom + gap, margin, Math.max(margin, vh - height - margin));
    bubble.dataset.side = side;
    placeFixed(bubble, left, top);
    const actualLeft = bubble.getBoundingClientRect().left;
    const center = rect.left + Math.min(rect.width, 160) / 2;
    bubble.style.setProperty("--arrow-x", `${clamp(center - actualLeft, 16, Math.max(16, width - 16))}px`);
  }

  function closeBubble(restoreFocus = true) {
    if (!bubble) return;
    const trigger = bubbleTrigger;
    bubble.remove();
    bubble = null;
    bubbleTrigger = null;
    if (restoreFocus) trigger?.focus();
  }

  function openLogoutBubble(trigger) {
    if (bubble) {
      closeBubble();
      return;
    }
    openInstance?.close();
    const titleId = nextId("ui-popover-title");
    const el = document.createElement("div");
    el.className = "ui-popover";
    el.setAttribute("role", "alertdialog");
    el.setAttribute("aria-labelledby", titleId);
    const arrow = document.createElement("span");
    arrow.className = "ui-popover-arrow";
    arrow.setAttribute("aria-hidden", "true");
    const title = document.createElement("p");
    title.id = titleId;
    title.className = "ui-popover-title";
    title.textContent = "确定退出登录？";
    const error = document.createElement("p");
    error.className = "ui-popover-error";
    error.setAttribute("role", "alert");
    error.hidden = true;
    const actions = document.createElement("div");
    actions.className = "ui-popover-actions";
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "danger primary";
    confirm.textContent = "退出";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.textContent = "取消";
    actions.append(confirm, cancel);
    el.append(arrow, title, error, actions);
    document.body.append(el);
    bubble = el;
    bubbleTrigger = trigger;
    positionBubble();
    cancel.focus({ preventScroll: true });

    cancel.addEventListener("click", () => closeBubble());
    el.addEventListener("focusout", (event) => {
      const next = event.relatedTarget;
      if (next && !el.contains(next) && next !== trigger) closeBubble(false);
    });
    confirm.addEventListener("click", async () => {
      confirm.disabled = cancel.disabled = true;
      error.hidden = true;
      confirm.textContent = "退出中…";
      try {
        await logout();
      } catch (failure) {
        if (bubble !== el) return;
        error.textContent = failure.message || "退出失败，请重试。";
        error.hidden = false;
        confirm.textContent = "重试";
        confirm.disabled = cancel.disabled = false;
        confirm.focus({ preventScroll: true });
        positionBubble();
      }
    });
  }

  async function readError(response, fallback) {
    try {
      const body = await response.json();
      if (body && typeof body.error === "string" && body.error) return body.error;
    } catch {
      // 非 JSON 响应，使用兜底文案
    }
    return fallback;
  }

  async function logout() {
    let session;
    try {
      session = await fetch("/api/session", { headers: { Accept: "application/json" }, cache: "no-store" });
    } catch {
      throw new Error("网络不可用，请稍后重试。");
    }
    if (session.status === 401) {
      location.assign("/login");
      return;
    }
    if (!session.ok) throw new Error(await readError(session, "无法获取会话信息，请稍后重试。"));
    const { csrf } = await session.json();
    let response;
    try {
      response = await fetch("/logout", {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
        body: "csrf=" + encodeURIComponent(csrf),
      });
    } catch {
      throw new Error("网络不可用，请稍后重试。");
    }
    if (!response.ok) throw new Error(await readError(response, "退出失败，请重试。"));
    let target = "/login";
    try {
      const body = await response.json();
      if (typeof body.redirect === "string" && body.redirect.startsWith("/") && !body.redirect.startsWith("//")) target = body.redirect;
    } catch {
      // 保持默认跳转
    }
    location.assign(target);
  }

  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.target instanceof Element ? event.target.closest('a.sidebar-foot[href="/logout"]') : null;
    if (!link) return;
    event.preventDefault();
    openLogoutBubble(link);
  });
  document.addEventListener("pointerdown", (event) => {
    if (!bubble) return;
    const target = event.target;
    if (bubble.contains(target) || bubbleTrigger?.contains(target)) return;
    closeBubble(false);
  }, true);
  window.addEventListener("resize", positionBubble);
  window.addEventListener("scroll", (event) => {
    if (bubble && !bubble.contains(event.target)) positionBubble();
  }, true);

  // ---------------------------------------------------------------- EasyUI.confirm
  /**
   * 自绘确认对话框，代替 window.confirm。
   * options: { title, message, confirmText, cancelText, danger }
   * 返回 Promise<boolean>。
   */
  function confirmDialog(options = {}) {
    return new Promise((resolve) => {
      const opener = document.activeElement;
      const dialog = document.createElement("dialog");
      dialog.className = "ui-confirm";
      const titleId = nextId("ui-confirm-title");
      dialog.setAttribute("aria-labelledby", titleId);
      const form = document.createElement("form");
      form.method = "dialog";
      const title = document.createElement("h2");
      title.id = titleId;
      title.textContent = options.title || "请确认";
      form.append(title);
      if (options.message) {
        const message = document.createElement("p");
        message.textContent = options.message;
        form.append(message);
      }
      const actions = document.createElement("div");
      actions.className = "ui-confirm-actions";
      const cancel = document.createElement("button");
      cancel.type = "submit";
      cancel.value = "cancel";
      cancel.textContent = options.cancelText || "取消";
      const accept = document.createElement("button");
      accept.type = "submit";
      accept.value = "ok";
      accept.className = options.danger ? "danger primary" : "primary";
      accept.textContent = options.confirmText || "确定";
      actions.append(cancel, accept);
      form.append(actions);
      dialog.append(form);
      dialog.addEventListener("close", () => {
        const accepted = dialog.returnValue === "ok";
        dialog.remove();
        if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
        resolve(accepted);
      });
      document.body.append(dialog);
      dialog.showModal();
      cancel.focus();
    });
  }

  // ---------------------------------------------------------------- 功能开关
  // 数据来自 /api/features。本脚本以同步 <script src> 放在 <head> 中，保证首次绘制前就已就绪：
  //   1. 立刻（不等 DOM）按 localStorage 里上次的结果设置 <html data-on / data-off / data-feature-off>，
  //      导航状态点、关闭态隐藏都由 CSS 依据这些属性完成，首帧即与最终状态一致；
  //   2. 同时马上发出 /api/features 请求，DOM 就绪且数据到达后再校正并缓存。
  // 开关条与关闭空态的骨架直接写在各页 HTML 里（占位、尺寸稳定），这里只负责填充与绑定事件。
  // 页面 <body data-feature="rules|ddns|proxy">：整页关闭时设置 html[data-feature-off]；
  // <section data-feature-section="acme"> 区块关闭时设置 section[data-feature-off]。
  // 暴露 EasyUI.featureOff / EasyUI.isFeatureOff(name) / EasyUI.ready 供页面脚本停止轮询。
  const FEATURE_LINKS = { "/traversal": "rules", "/forward": "rules", "/ddns": "ddns", "/proxy": "proxy", "/certs": "acme" };
  const CACHE_KEY = "easypanel.features";
  const root = document.documentElement;
  let pageFeature = FEATURE_LINKS[location.pathname.replace(/\/+$/, "") || "/"] || "";
  let features = null;
  let featuresCsrf = "";
  const forcedOff = new Set(); // 页面脚本从 API 的 disabled:true 得知已关闭的功能
  const featureBars = new Map(); // 功能名 -> 开关条

  const featureEntry = (name) => features?.find((item) => item.name === name) || null;
  const isFeatureOff = (name = pageFeature) => forcedOff.has(name) || (name !== "" && featureEntry(name)?.enabled === false);

  function setMarks(on, off) {
    if (on.length || off.length) {
      root.dataset.on = on.join(" ");
      root.dataset.off = off.join(" ");
    } else {
      delete root.dataset.on;
      delete root.dataset.off;
    }
    root.toggleAttribute("data-feature-off", pageFeature !== "" && off.includes(pageFeature));
  }

  try {
    const cached = JSON.parse(localStorage.getItem(CACHE_KEY) || "null");
    if (cached && Array.isArray(cached.on) && Array.isArray(cached.off)) {
      setMarks(cached.on.filter((x) => typeof x === "string"), cached.off.filter((x) => typeof x === "string"));
    }
  } catch {
    // 缓存不可用（隐私模式、数据损坏）：退化为等待网络数据
  }

  function syncMarks() {
    if (!features) return;
    const on = [];
    const off = [];
    for (const item of features) (item.enabled && !forcedOff.has(item.name) ? on : off).push(item.name);
    setMarks(on, off);
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify({ on, off }));
    } catch {
      // 忽略写入失败
    }
  }

  function renderNav() {
    if (!features) return;
    for (const link of document.querySelectorAll(".side-nav .nav-link")) {
      const name = FEATURE_LINKS[new URL(link.href, location.href).pathname];
      const entry = name && featureEntry(name);
      if (!entry) continue;
      link.title = isFeatureOff(name) ? `${entry.label}已关闭` : `${entry.label}已开启`;
    }
  }

  function buildFeatureBar(name) {
    const bar = document.createElement("section");
    bar.className = "feature-bar";
    bar.dataset.featureBar = name;
    bar.setAttribute("aria-label", "功能开关");
    const copy = document.createElement("div");
    copy.className = "feature-bar-copy";
    const title = document.createElement("strong");
    const stateText = document.createElement("span");
    stateText.className = "feature-bar-state";
    copy.append(title, stateText);
    const error = document.createElement("p");
    error.className = "feature-bar-error";
    error.setAttribute("role", "alert");
    error.hidden = true;
    const sw = document.createElement("button");
    sw.type = "button";
    sw.className = "feature-switch";
    sw.setAttribute("role", "switch");
    bar.append(copy, error, sw);
    return bar;
  }

  /** 取得（或创建）功能的开关条：优先使用页面 HTML 里预留的骨架。 */
  function adoptBar(host, name, placeBar) {
    let bar = featureBars.get(name);
    if (bar) return bar;
    // 页面级开关放在顶栏里；区块级开关仍在区块内。
    bar = host.querySelector(`:scope > .feature-bar[data-feature-bar="${name}"]`) ||
      document.querySelector(`.topbar .feature-bar[data-feature-bar="${name}"]`);
    if (!bar) {
      bar = buildFeatureBar(name);
      placeBar(bar);
    }
    bar.parts = {
      name: bar.querySelector(".feature-bar-copy > strong"),
      stateText: bar.querySelector(".feature-bar-state"),
      error: bar.querySelector(".feature-bar-error"),
      sw: bar.querySelector(".feature-switch"),
    };
    bar.parts.sw.disabled = false;
    bar.parts.sw.addEventListener("click", () => toggleFeature(name, !(featureEntry(name)?.enabled && !forcedOff.has(name))));
    featureBars.set(name, bar);
    return bar;
  }

  /** 渲染某个功能的开关条与关闭空态。host 为承载容器（main.content 或功能区块）。 */
  function renderFeatureBlock(host, name, placeBar) {
    const entry = featureEntry(name);
    if (!host || !entry) return;
    const off = isFeatureOff(name);
    host.toggleAttribute("data-feature-off", off);
    const bar = adoptBar(host, name, placeBar);
    const { name: title, sw } = bar.parts;
    title.textContent = entry.label;
    bar.dataset.state = off ? "off" : "on";
    sw.setAttribute("aria-checked", String(!off));
    sw.setAttribute("aria-label", `${off ? "打开" : "关闭"}${entry.label}`);
    sw.title = off ? "打开此功能" : "关闭此功能";

    let empty = host.querySelector(":scope > .feature-off-state");
    if (!empty && off) {
      empty = document.createElement("div");
      empty.className = "feature-off-state";
      const mark = document.createElement("span");
      mark.className = "empty-mark";
      mark.setAttribute("aria-hidden", "true");
      mark.innerHTML = "<i></i><i></i><i></i>";
      const heading = document.createElement("h3");
      const text = document.createElement("p");
      text.textContent = "打开后即可配置和使用，已有配置会保留。";
      const open = document.createElement("button");
      open.type = "button";
      open.className = "primary";
      open.textContent = "打开";
      empty.append(mark, heading, text, open);
      if (bar.parentElement === host) bar.after(empty);
      else host.prepend(empty);
    }
    if (empty) {
      const heading = empty.querySelector("h3");
      if (heading) heading.textContent = `${entry.label}当前已关闭`;
      const open = empty.querySelector("button");
      if (open && !open.dataset.bound) {
        open.dataset.bound = "1";
        open.disabled = false;
        open.addEventListener("click", () => toggleFeature(name, true));
      }
      if (!empty.hasAttribute("data-static") && !off) empty.remove();
    }
  }

  function renderFeatures() {
    renderNav();
    const main = document.querySelector("main.content");
    if (main && pageFeature && featureEntry(pageFeature)) {
      renderFeatureBlock(main, pageFeature, (bar) => {
        const head = main.querySelector(":scope > .page-head");
        if (head) head.after(bar);
        else main.prepend(bar);
      });
    }
    for (const section of document.querySelectorAll("[data-feature-section]")) {
      renderFeatureBlock(section, section.dataset.featureSection, (bar) => section.prepend(bar));
    }
  }

  const featureBusy = new Set();
  async function toggleFeature(name, enabled) {
    const bar = featureBars.get(name);
    if (featureBusy.has(name) || !bar) return;
    featureBusy.add(name);
    const { sw } = bar.parts;
    const extra = document.querySelector("main.content > .feature-off-state button, [data-feature-section] > .feature-off-state button");
    sw.disabled = true;
    if (extra) extra.disabled = true;
    try {
      let response;
      try {
        response = await fetch(`/api/features/${encodeURIComponent(name)}`, {
          method: "PUT",
          headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": featuresCsrf },
          body: JSON.stringify({ enabled }),
        });
      } catch {
        throw new Error("网络不可用，请稍后重试。");
      }
      if (response.status === 401) {
        location.assign("/login");
        return;
      }
      if (!response.ok) throw new Error(await readError(response, `切换失败（HTTP ${response.status}）。`));
      // 先把新状态写进缓存，刷新后的首帧就直接是正确状态，不会先闪一下旧状态。
      const entry = featureEntry(name);
      if (entry) {
        entry.enabled = enabled;
        forcedOff.delete(name);
        syncMarks();
      }
      location.reload();
    } catch (failure) {
      toast(failure.message || "切换失败，请重试。", { type: "error" });
      sw.disabled = false;
      if (extra) extra.disabled = false;
      featureBusy.delete(name);
    }
  }

  const domReady = new Promise((resolve) => {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", resolve, { once: true });
    else resolve();
  });

  async function fetchFeatures() {
    try {
      const response = await fetch("/api/features", { headers: { Accept: "application/json" }, cache: "no-store" });
      if (!response.ok) return null;
      const data = await response.json();
      return data && Array.isArray(data.features) ? data : null;
    } catch {
      return null; // 读取失败：页面脚本照常启动，不显示开关条
    }
  }

  // 脚本一执行就发出请求（此时 DOM 还没解析完），与页面其余资源并行。
  const featuresReady = (async () => {
    const data = await fetchFeatures();
    await domReady;
    pageFeature = document.body?.dataset.feature || pageFeature;
    if (!data) {
      setMarks([], []); // 没有可靠数据时不沿用缓存，避免错误地隐藏内容
      return;
    }
    features = data.features;
    featuresCsrf = typeof data.csrf === "string" ? data.csrf : "";
    syncMarks();
    renderFeatures();
  })();

  /** 页面脚本在 API 返回 disabled:true 时调用（默认当前页面功能），保证与开关条状态一致。 */
  function markFeatureOff(name = pageFeature) {
    if (!name || forcedOff.has(name)) return;
    forcedOff.add(name);
    if (features) {
      syncMarks();
      renderFeatures();
    }
  }

  window.EasyUI = Object.freeze({
    confirm: confirmDialog,
    toast,
    ready: featuresReady,
    get featureOff() { return isFeatureOff(pageFeature); },
    isFeatureOff,
    markFeatureOff,
  });

  // ---------------------------------------------------------------- Toast 提示
  // 所有操作结果统一用浮在页面右上角的 toast 提示，不往页面里插入元素，避免布局抖动。
  // EasyUI.toast(message, { type: "success" | "error" | "info", duration })
  let toastStack = null;
  function toast(message, options = {}) {
    if (!message) return;
    const type = options.type || "success";
    if (!toastStack) {
      toastStack = document.createElement("div");
      toastStack.className = "toast-stack";
      document.body.append(toastStack);
    }
    // 同一条消息正在显示时只刷新计时，不重复堆叠。
    for (const existing of toastStack.children) {
      if (existing.dataset.message === message && existing.dataset.type === type) {
        existing.restart();
        return;
      }
    }
    const item = document.createElement("div");
    item.className = "toast";
    item.dataset.type = type;
    item.dataset.message = message;
    item.setAttribute("role", type === "error" ? "alert" : "status");
    item.textContent = message;
    let timer = 0;
    const close = () => {
      clearTimeout(timer);
      item.classList.add("is-leaving");
      setTimeout(() => item.remove(), 180);
    };
    item.restart = () => {
      clearTimeout(timer);
      timer = setTimeout(close, options.duration ?? (type === "error" ? 6000 : 3000));
    };
    item.addEventListener("click", close);
    toastStack.append(item);
    while (toastStack.children.length > 4) toastStack.firstElementChild.remove();
    item.restart();
  }

  // ---------------------------------------------------------------- 页内标签页
  // 结构：<div data-tabs><button data-tab="a">…</div> 与同级的 <div data-tab-panel="a">。
  // 第一个标签为默认页；其余标签写入 location.hash，刷新或分享链接时保持所在标签。
  // 父元素记录 data-tab，供 CSS 按标签切换页头按钮；切换时派发 easy:tab 事件。
  function initTabs() {
    for (const bar of document.querySelectorAll("[data-tabs]")) {
      const buttons = [...bar.querySelectorAll("[data-tab]")];
      if (!buttons.length) continue;
      // 标签栏可能放在页面操作栏里（与按钮同一行），面板则是 main 的直接子元素。
      const scope = bar.closest("main") || bar.parentElement;
      const panels = new Map([...scope.querySelectorAll(":scope > [data-tab-panel]")].map((panel) => [panel.dataset.tabPanel, panel]));
      const first = buttons[0].dataset.tab;
      const select = (name, updateHash) => {
        if (!panels.has(name)) name = first;
        for (const button of buttons) {
          const on = button.dataset.tab === name;
          button.setAttribute("aria-selected", String(on));
          button.tabIndex = on ? 0 : -1;
          button.classList.toggle("is-current", on);
          const panel = panels.get(button.dataset.tab);
          if (panel) {
            if (!panel.id) panel.id = "tab-panel-" + button.dataset.tab;
            button.setAttribute("aria-controls", panel.id);
            panel.setAttribute("role", "tabpanel");
          }
        }
        for (const [key, panel] of panels) panel.hidden = key !== name;
        scope.dataset.tab = name;
        if (updateHash) history.replaceState(history.state, "", name === first ? location.pathname + location.search : "#" + name);
        document.dispatchEvent(new CustomEvent("easy:tab", { detail: { name } }));
      };
      bar.addEventListener("click", (event) => {
        const button = event.target instanceof Element ? event.target.closest("[data-tab]") : null;
        if (button && bar.contains(button)) select(button.dataset.tab, true);
      });
      bar.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        const index = buttons.indexOf(document.activeElement);
        if (index < 0) return;
        const next = buttons[(index + (event.key === "ArrowRight" ? 1 : buttons.length - 1)) % buttons.length];
        select(next.dataset.tab, true);
        next.focus();
        event.preventDefault();
      });
      window.addEventListener("hashchange", () => select(location.hash.slice(1), false));
      select(location.hash.slice(1), false);
    }
  }

  // ---------------------------------------------------------------- 侧边栏分组折叠
  // 折叠状态按分组标识记在 localStorage；当前页所在的分组始终展开。
  // 本脚本在 <head> 中同步执行：此刻就注入一段按记忆状态折叠的 CSS，首帧即为最终状态，
  // 不会先画成展开再收起（也不会触发箭头的旋转动画）。DOM 就绪后改由 .is-collapsed 类接管。
  const NAV_KEY = "easypanel.nav-collapsed";
  let navCollapsed;
  try {
    navCollapsed = new Set(JSON.parse(localStorage.getItem(NAV_KEY) || "[]").filter((key) => /^[a-z0-9-]+$/.test(key)));
  } catch {
    navCollapsed = new Set();
  }
  const navEarlyStyle = document.createElement("style");
  navEarlyStyle.textContent = [...navCollapsed].map((key) =>
    `.nav-group[data-nav-group="${key}"]:not(.has-current)>.nav-group-items{display:none}` +
    `.nav-group[data-nav-group="${key}"]:not(.has-current) .nav-caret{transform:rotate(-45deg)}`).join("");
  if (navEarlyStyle.textContent) document.head.append(navEarlyStyle);

  function initNavGroups() {
    const collapsed = navCollapsed;
    for (const group of document.querySelectorAll(".nav-group")) {
      const head = group.querySelector(".nav-group-head");
      const name = group.dataset.navGroup || "";
      const apply = (fold) => {
        group.classList.toggle("is-collapsed", fold);
        head?.setAttribute("aria-expanded", String(!fold));
      };
      apply(collapsed.has(name) && !group.classList.contains("has-current"));
      navEarlyStyle.remove();
      head?.addEventListener("click", () => {
        const fold = !group.classList.contains("is-collapsed");
        apply(fold);
        if (fold) collapsed.add(name);
        else collapsed.delete(name);
        try {
          localStorage.setItem(NAV_KEY, JSON.stringify([...collapsed]));
        } catch {
          // 忽略写入失败
        }
      });
    }
  }

  // ---------------------------------------------------------------- 启动
  domReady.then(() => {
    initNavGroups();
    initTabs();
    enhanceWithin(document.documentElement);
    new MutationObserver((records) => {
      for (const record of records) {
        for (const node of record.removedNodes) releaseWithin(node);
        for (const node of record.addedNodes) enhanceWithin(node);
      }
    }).observe(document.documentElement, { childList: true, subtree: true });
  });
})();
