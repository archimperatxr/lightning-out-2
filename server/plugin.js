import crypto from 'node:crypto'

function getEnv(env) {
  return {
    SALESFORCE_ORG_DOMAIN: env.SALESFORCE_ORG_DOMAIN || env.VITE_SALESFORCE_ORG_DOMAIN || '',
    SALESFORCE_CLIENT_ID: env.SALESFORCE_CLIENT_ID || '',
    SALESFORCE_CLIENT_SECRET: env.SALESFORCE_CLIENT_SECRET || '',
    SALESFORCE_REDIRECT_URI: env.SALESFORCE_REDIRECT_URI || '',
    SALESFORCE_APP_ID: env.SALESFORCE_APP_ID || env.VITE_SALESFORCE_APP_ID || '',
    SESSION_SECRET: env.SESSION_SECRET || 'dev-secret-change-me',
  }
}

const sessions = new Map()

function parseCookies(req) {
  const cookieHeader = req.headers.cookie || ''
  const cookies = {}
  for (const part of cookieHeader.split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key) cookies[key] = rest.join('=')
  }
  return cookies
}

function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url')
}

function setSessionCookie(res, sessionId, secret) {
  const signed = `${sessionId}.${sign(sessionId, secret)}`
  res.setHeader('Set-Cookie', `sid=${signed}; HttpOnly; Path=/; SameSite=Lax`)
}

function getSessionId(req, secret) {
  const cookies = parseCookies(req)
  const raw = cookies.sid
  if (!raw) return null
  const idx = raw.lastIndexOf('.')
  if (idx === -1) return null
  const id = raw.slice(0, idx)
  const sig = raw.slice(idx + 1)
  if (sign(id, secret) !== sig) return null
  return id
}

async function handleCallback(req, res, sessionId, cfg) {
  const url = new URL(req.url, 'http://localhost')
  const code = url.searchParams.get('code')
  const error = url.searchParams.get('error')
  const errorDescription = url.searchParams.get('error_description')
  const returnedState = url.searchParams.get('state')

  const expectedState = sessions.get(sessionId)?.oauthState

  if (!error && expectedState && returnedState !== expectedState) {
    sessions.set(sessionId, {
      authError: 'Invalid OAuth state parameter. Please try signing in again.',
    })
    res.statusCode = 302
    res.setHeader('Location', '/')
    res.end()
    return
  }

  if (error) {
    sessions.set(sessionId, {
      authError: `Salesforce returned an error: ${error}${errorDescription ? ' — ' + errorDescription : ''}`,
    })
    res.statusCode = 302
    res.setHeader('Location', '/')
    res.end()
    return
  }

  if (!code) {
    sessions.set(sessionId, { authError: 'No authorization code was returned from Salesforce.' })
    res.statusCode = 302
    res.setHeader('Location', '/')
    res.end()
    return
  }

  try {
    const codeVerifier = sessions.get(sessionId)?.codeVerifier
    if (!codeVerifier) {
      throw new Error('Missing PKCE code verifier for this session. Please try signing in again.')
    }

    const tokenParams = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: cfg.SALESFORCE_CLIENT_ID,
      client_secret: cfg.SALESFORCE_CLIENT_SECRET,
      redirect_uri: cfg.SALESFORCE_REDIRECT_URI,
      code,
      code_verifier: codeVerifier,
    })

    const tokenRes = await fetch(`${cfg.SALESFORCE_ORG_DOMAIN}/services/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: tokenParams.toString(),
    })

    if (!tokenRes.ok) {
      const body = await tokenRes.text()
      throw new Error(`Token exchange failed (${tokenRes.status}): ${body}`)
    }

    const tokenData = await tokenRes.json()
    const accessToken = tokenData.access_token

    if (!accessToken) {
      throw new Error('No access_token in the token response.')
    }

    const singleAccessParams = new URLSearchParams({ app_id: cfg.SALESFORCE_APP_ID })

    const singleRes = await fetch(`${cfg.SALESFORCE_ORG_DOMAIN}/services/oauth2/singleaccess`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: singleAccessParams.toString(),
    })

    if (!singleRes.ok) {
      const body = await singleRes.text()
      throw new Error(`Single-access request failed (${singleRes.status}): ${body}`)
    }

    const singleData = await singleRes.json()
    const frontdoorUrl = singleData.frontdoor_url

    if (!frontdoorUrl) {
      throw new Error('No frontdoor_url in the single-access response.')
    }

    sessions.set(sessionId, { frontdoorUrl })
    res.statusCode = 302
    res.setHeader('Location', '/')
    res.end()
  } catch (err) {
    sessions.set(sessionId, { authError: err instanceof Error ? err.message : String(err) })
    res.statusCode = 302
    res.setHeader('Location', '/')
    res.end()
  }
}

function sendJson(res, status, data) {
  res.statusCode = status
  res.setHeader('Content-Type', 'application/json')
  res.end(JSON.stringify(data))
}

export function salesforcePlugin() {
  return {
    name: 'salesforce-oauth',
    configureServer(server) {
      const cfg = getEnv(process.env)

      server.middlewares.use(async (req, res, next) => {
        const url = new URL(req.url, 'http://localhost')
        const pathname = url.pathname

        if (pathname === '/oauth/login') {
          let sessionId = getSessionId(req, cfg.SESSION_SECRET)
          if (!sessionId) {
            sessionId = crypto.randomUUID()
            setSessionCookie(res, sessionId, cfg.SESSION_SECRET)
          }

          const state = crypto.randomUUID()

          // PKCE: generate a code verifier and its S256 challenge
          const codeVerifier = crypto.randomBytes(64).toString('base64url')
          const codeChallenge = crypto
            .createHash('sha256')
            .update(codeVerifier)
            .digest('base64url')

          const existing = sessions.get(sessionId) || {}
          sessions.set(sessionId, { ...existing, oauthState: state, codeVerifier })

          const params = new URLSearchParams({
            client_id: cfg.SALESFORCE_CLIENT_ID,
            redirect_uri: cfg.SALESFORCE_REDIRECT_URI,
            response_type: 'code',
            scope: 'web api',
            state,
            code_challenge: codeChallenge,
            code_challenge_method: 'S256',
          })
          res.statusCode = 302
          res.setHeader(
            'Location',
            `${cfg.SALESFORCE_ORG_DOMAIN}/services/oauth2/authorize?${params.toString()}`,
          )
          res.end()
          return
        }

        if (pathname === '/oauth/callback') {
          let sessionId = getSessionId(req, cfg.SESSION_SECRET)
          if (!sessionId) {
            sessionId = crypto.randomUUID()
            setSessionCookie(res, sessionId, cfg.SESSION_SECRET)
          }
          await handleCallback(req, res, sessionId, cfg)
          return
        }

        if (pathname === '/api/session') {
          let sessionId = getSessionId(req, cfg.SESSION_SECRET)
          let session = sessionId ? sessions.get(sessionId) : null
          const authError = session?.authError || ''
          if (session) session.authError = null

          if (!session) {
            sessionId = crypto.randomUUID()
            setSessionCookie(res, sessionId, cfg.SESSION_SECRET)
          }

          sendJson(res, 200, {
            frontdoorUrl: session?.frontdoorUrl || '',
            error: authError || '',
          })
          return
        }

        next()
      })
    },
  }
}
