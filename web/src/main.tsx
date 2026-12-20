import '@star/ui/polyfills'
import '@star/ui/styles.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { configureTheme, initAccent, initTheme } from '@star/ui'
import App from './App'

configureTheme({ storagePrefix: 'starpanel' })
initTheme()
initAccent()
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
