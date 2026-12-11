import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// The production build targets GitHub Pages under `/pigbom/`.
// `VITE_BASE` lets forks deploy under a different path or a custom domain.
const base = process.env.VITE_BASE ?? (process.env.NODE_ENV === 'production' ? '/pigbom/' : '/')

export default defineConfig({
  base,
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  worker: {
    format: 'es',
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    reportCompressedSize: false,
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined
          if (id.includes('fflate') || id.includes('/yaml/') || id.includes('smol-toml') || id.includes('fast-xml-parser')) {
            return 'parsers'
          }
          if (id.includes('react') || id.includes('scheduler')) return 'react'
          if (id.includes('@tanstack')) return 'virtual'
          if (id.includes('zustand')) return 'state'
          return 'vendor'
        },
      },
    },
  },
  server: {
    port: 5173,
    host: '127.0.0.1',
  },
  preview: {
    port: 4173,
    host: '127.0.0.1',
  },
})
