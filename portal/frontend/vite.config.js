import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

const backendUrl = process.env.VITE_API_URL || 'http://localhost:8000'
const backendWs  = backendUrl.replace(/^http/, 'ws')

export default defineConfig({
  plugins: [vue()],
  server: {
    proxy: {
      // In dev mode, forward /api and /ws to the portal backend.
      // Override backend host with VITE_API_URL=http://your-host:8000 in .env.local
      // In production, Caddy handles this proxy instead.
      '/api': { target: backendUrl, changeOrigin: true },
      '/ws':  { target: backendWs,  ws: true },
    },
  },
})
