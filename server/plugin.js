import { getEnv, handleLogin, handleCallback, handleSession } from './salesforce.js'

// Dev-only bridge: exposes the same OAuth routes that the Vercel serverless
// functions in /api provide, so `vite dev` behaves like production.
export function salesforcePlugin() {
  return {
    name: 'salesforce-oauth',
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        const cfg = getEnv(process.env)
        const pathname = new URL(req.url, 'http://localhost').pathname

        try {
          if (pathname === '/oauth/login') return handleLogin(req, res, cfg)
          if (pathname === '/oauth/callback') return await handleCallback(req, res, cfg)
          if (pathname === '/api/session') return handleSession(req, res, cfg)
        } catch (err) {
          res.statusCode = 500
          res.setHeader('Content-Type', 'application/json')
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }))
          return
        }

        next()
      })
    },
  }
}
