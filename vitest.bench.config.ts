import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    environment: 'node',
    include: ['benchmarks/**/*.bench.test.ts'],
    testTimeout: 1_200_000,
    hookTimeout: 120_000,
    reporters: ['default'],
    fileParallelism: false,
  },
})
