// Applies the saved theme before the first paint (a classic, blocking script:
// the panel's CSP is script-src 'self', so it cannot be inline). App.tsx's
// useTheme keeps it up to date afterwards.
try {
  const t = localStorage.getItem('relnet.theme')
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t
} catch {}
