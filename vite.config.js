import { defineConfig, loadEnv } from 'vite'
import { salesforcePlugin } from './server/plugin.js'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  Object.assign(process.env, env)

  return {
    plugins: [salesforcePlugin()],
    server: {
      host: true,
      allowedHosts: true,
    },
  }
})
