import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'

/**
 * Bundles the Pig BOM CLI for Node (see src/cli/main.ts).
 *
 * Dependencies stay external and are resolved from node_modules; only our own
 * TypeScript sources are bundled, producing a single `dist-cli/pigbom.mjs`.
 */
export default defineConfig({
  publicDir: false,
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  build: {
    ssr: 'src/cli/main.ts',
    outDir: 'dist-cli',
    target: 'node22',
    minify: false,
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        entryFileNames: 'pigbom.mjs',
        format: 'es',
      },
    },
  },
})
