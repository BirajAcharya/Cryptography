import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  define: {
    global: 'window',
  },
  server: {
    host: true,
    port: 5174,
    allowedHosts: ['pua5k4zgdg3ifnagi37vdolzznm6ey4kyv5w2ipbhqhtvzoqpadmuryd.onion', '.onion']
  }
})
