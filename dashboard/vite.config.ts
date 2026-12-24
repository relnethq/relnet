import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In dev, /v1 is proxied to the control server, so the browser talks to one
// origin and the API needs no CORS. `npm run build` writes into
// internal/panel/dist/app, which the relnet binary embeds and serves at /.
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../internal/panel/dist/app', emptyOutDir: true },
  server: {
    port: 5173,
    // changeOrigin off (a plain string turns it on): the control server
    // refuses a session's writes when Origin and Host differ.
    proxy: Object.fromEntries(
      ['/v1', '/healthz', '/install.sh'].map((p) => [p, { target: 'http://localhost:7070', changeOrigin: false }]),
    ),
  },
})
