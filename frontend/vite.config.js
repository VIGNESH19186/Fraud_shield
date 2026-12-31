import { loadEnv } from 'vite'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export default ({ mode }) => {
  const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const env = loadEnv(mode, projectRoot, '')
  return {
    esbuild: { jsx: 'automatic' },
    server: { proxy: { '/api': env.BACKEND_URL || 'http://127.0.0.1:5001' } }
  }
}
