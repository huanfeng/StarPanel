(() => {
  // 只在本地保存账号（不保存密码）；密码交给浏览器/密码管理器。表单仍是原生 POST，不拦截提交。
  const KEY = "starpanel.username";
  const form = document.querySelector('form[action="/login"]');
  if (!form) return;
  const user = form.elements.username;
  const pass = form.elements.password;
  const remember = document.getElementById("remember-username");
  let saved = "";
  try { saved = localStorage.getItem(KEY) || ""; } catch { /* 隐私模式下可能不可用 */ }
  if (saved) {
    user.value = saved;
    remember.checked = true;
    pass.focus();
  } else {
    user.focus();
  }
  form.addEventListener("submit", () => {
    try {
      if (remember.checked && user.value) localStorage.setItem(KEY, user.value);
      else localStorage.removeItem(KEY);
    } catch { /* 忽略存储失败 */ }
  });
  remember.addEventListener("change", () => {
    if (remember.checked) return;
    try { localStorage.removeItem(KEY); } catch { /* 忽略 */ }
  });
})();
