import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [vue()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    // The content security policy forbids the inline preload polyfill.
    modulePreload: { polyfill: false },
    // The content security policy forbids data: fonts.
    assetsInlineLimit: 0,
  },
  server: {
    host: '127.0.0.1',
    proxy: {
      '/api': 'http://127.0.0.1:8443',
      '/healthz': 'http://127.0.0.1:8443',
      '/readyz': 'http://127.0.0.1:8443',
    },
  },
  test: {
    include: ['src/**/*.test.ts'],
  },
})
