import { defineConfig } from 'vite'
import preact from '@preact/preset-vite'

// Two pages: the simulator at / and the original 2025 game at /legacy/
export default defineConfig({
  plugins: [preact()],
  base: '/palo-rules-game/',
  build: {
    rollupOptions: { input: { main: 'index.html', legacy: 'legacy/index.html' } },
  },
})
