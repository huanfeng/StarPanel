/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// 开发时把接口代理到本机运行的 StarPanel(starpanel web -listen 127.0.0.1:18789)。
const target = process.env.VITE_API_TARGET || 'http://127.0.0.1:18789'
const browsers = ['chrome87', 'edge88', 'firefox78', 'safari14']

export default defineConfig({
  base: '/',
  plugins: [react(), tailwindcss()],
  build: { target: browsers, cssTarget: browsers, outDir: 'dist', emptyOutDir: true },
  // @star/ui 以源码形态分发,交给 Vite 直接编译,不做依赖预构建
  optimizeDeps: { exclude: ['@star/ui'] },
  server: {
    port: Number(process.env.VITE_DEV_PORT || '5175'),
    proxy: {
      '/api': { target, changeOrigin: true },
      '/logout': { target, changeOrigin: true },
      // GET /login 是前端自己的登录页,只有提交(POST)转给后端
      '/login': { target, changeOrigin: true, bypass: (req) => (req.method === 'GET' ? req.url : undefined) },
    },
  },
  test: { environment: 'jsdom', setupFiles: ['./vitest.setup.ts'], globals: true },
})
