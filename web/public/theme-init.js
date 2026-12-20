// 在首帧前套用主题,避免深色模式下闪白(与 main.tsx 里 configureTheme 的前缀一致)
try {
  var t = localStorage.getItem('starpanel-theme') || 'system'
  var dark = t === 'dark' || (t === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.classList.toggle('dark', dark)
  var a = localStorage.getItem('starpanel-accent')
  if (a && a !== 'blue') document.documentElement.setAttribute('data-accent', a)
} catch (e) {}
