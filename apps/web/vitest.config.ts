import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

const src = fileURLToPath(new URL('./src', import.meta.url))

export default defineConfig({
  resolve: {
    alias: {
      '@': src,
      // Só existe para o bundler do Next barrar import em componente de cliente.
      'server-only': `${src}/lib/__tests__/server-only.ts`,
    },
  },
})
