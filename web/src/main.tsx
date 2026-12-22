import '@star/ui/polyfills'
import '@star/ui/styles.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { configureTheme, initAccent, initTheme, setFaviconGlyph } from '@star/ui'
import App from './App'
import { BRAND_GLYPH } from './lib/brand'

configureTheme({ storagePrefix: 'starpanel' })
setFaviconGlyph(BRAND_GLYPH)
initTheme()
initAccent()
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
