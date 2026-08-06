import crypto from 'node:crypto'

// Resolve configuration from environment variables. Works in both the Vite dev
// server and Vercel serverless functions (both read from process.env).
export function getEnv(env = process.env) {
  return {
    SALESFORCE_ORG_DOMAIN: env.SALESFORCE_ORG_DOMAIN || env.VITE_SALESFORCE_ORG_DOMAIN || '',
    SALESFORCE_CLIENT_ID: env.SALESFORCE_CLIENT_ID || '',
    SALESFORCE_CLIENT_SECRET: env.SALESFORCE_CLIENT_SECRET || '',
    SALESFORCE_REDIRECT_URI: env.SALESFORCE_REDIRECT_URI || '',
    SALESFORCE_APP_ID: env.SALESFORCE_APP_ID || env.VITE_SALESFORCE_APP_ID || '',
    SESSION_SECRET: env.SESSION_SECRET || 'dev-secret-change-me',
  }
}


function parseCookies(req) {
  const cookieHeader = req.headers.cookie || ''
  const cookies = {}
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=')
    if (idx === -1) continue
    const key = part.slice(0, idx).trim()
    const val = part.slice(idx + 1).trim()
    if (key) cookies[key] = val
  }
  return cookies
}

function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url')
}

function signValue(value, secret) {
  const encoded = Buffer.from(String(value), 'utf8').toString('base64url')
  return `${encoded}.${sign(encoded, secret)}`
}

function readSignedValue(raw, secret) {
  if (!raw) return null
  const idx = raw.lastIndexOf('.')
  if (idx === -1) return null
  const encoded = raw.slice(0, idx)
  const sig = raw.slice(idx + 1)
  if (sign(encoded, secret) !== sig) return null
  try {
    return Buffer.from(encoded, 'base64url').toString('utf8')
  } catch {
    return null
  }
}


function getCookie(req, name, secret) {
  return readSignedValue(parseCookies(req)[name], secret)
}

function appendCookie(res, cookieStr) {
  const prev = res.getHeader('Set-Cookie')
  if (!prev) res.setHeader('Set-Cookie', [cookieStr])
  else if (Array.isArray(prev)) res.setHeader('Set-Cookie', [...prev, cookieStr])
  else res.setHeader('Set-Cookie', [prev, cookieStr])
}

function setSignedCookie(res, name, value, secret, { maxAge } = {}) {
  const parts = [
    `${name}=${signValue(value, secret)}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    'Secure',
  ]
  if (typeof maxAge === 'number') parts.push(`Max-Age=${maxAge}`)
  appendCookie(res, parts.join('; '))
}

function clearCookie(res, name) {
  appendCookie(res, `${name}=; HttpOnly; Path=/; SameSite=Lax; Secure; Max-Age=0`)
}


// Instead of redirecting home, we render a script that talks to the parent window
// We pass the frontdoorUrl directly back to avoid an extra network roundtrip on the client
function closeAuthPopup(res, frontdoorUrl = null) {
  const safeUrl = frontdoorUrl ? JSON.stringify(frontdoorUrl) : 'null';
  
  res.statusCode = 200
  res.setHeader('Content-Type', 'text/html')
  res.end(`
    <!DOCTYPE html>
    <html>
      <head><title>Authenticating...</title></head>
      <body>
        <script>
          if (window.opener) {
            window.opener.postMessage({ 
              type: 'oauth_complete',
              frontdoorUrl: ${safeUrl}
            }, window.location.origin);
          }
          window.close();
        </script>
        <p>Authentication complete. You can close this window.</p>
      </body>
    </html>
  `)
}

function getUrl(req) {
  const host = req.headers.host || 'localhost'
  return new URL(req.url, `http://${host}`)
}


export function handleLogin(req, res, cfg) {
  const state = crypto.randomUUID()
  const codeVerifier = crypto.randomBytes(64).toString('base64url')
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url')

  setSignedCookie(res, 'sf_state', state, cfg.SESSION_SECRET, { maxAge: 600 })
  setSignedCookie(res, 'sf_verifier', codeVerifier, cfg.SESSION_SECRET, { maxAge: 600 })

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
  res.setHeader('Location', `${cfg.SALESFORCE_ORG_DOMAIN}/services/oauth2/authorize?${params.toString()}`)
  res.end()
}


export async function handleCallback(req, res, cfg) {
  const url = getUrl(req)
  const code = url.searchParams.get('code')
  const error = url.searchParams.get('error')
  const errorDescription = url.searchParams.get('error_description')
  const returnedState = url.searchParams.get('state')

  const expectedState = getCookie(req, 'sf_state', cfg.SESSION_SECRET)
  const codeVerifier = getCookie(req, 'sf_verifier', cfg.SESSION_SECRET)

  clearCookie(res, 'sf_state')
  clearCookie(res, 'sf_verifier')

  const fail = (message) => {
    setSignedCookie(res, 'sf_error', message, cfg.SESSION_SECRET, { maxAge: 120 })
    // Close the popup with NO URL so the frontend knows there was an error
    closeAuthPopup(res)
  }

  if (error) {
    return fail(`Salesforce error: ${error}${errorDescription ? ' — ' + errorDescription : ''}`)
  }
  if (!expectedState || returnedState !== expectedState) {
    return fail('Invalid OAuth state parameter. Please try signing in again.')
  }
  if (!code) {
    return fail('No authorization code was returned from Salesforce.')
  }
  if (!codeVerifier) {
    return fail('Missing PKCE code verifier for this session. Please try signing in again.')
  }

  try {
    // 1. Exchange the auth code for a standard access token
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
    if (!accessToken) throw new Error('No access_token in the token response.')


    // 2. Exchange access token for time-bound single access Frontdoor URL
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
    // Support both schema naming conventions securely
    const frontdoorUrl = singleData.frontdoor_uri || singleData.frontdoor_url
    
    if (!frontdoorUrl) {
        throw new Error('No frontdoor_url or frontdoor_uri in the single-access response. Response: ' + JSON.stringify(singleData))
    }

    // 3. Store in session (for manual page refreshes later)
    setSignedCookie(res, 'sf_frontdoor', frontdoorUrl, cfg.SESSION_SECRET, { maxAge: 300 })
    
    // 4. Send success signal WITH the URL payload directly back to parent window
    closeAuthPopup(res, frontdoorUrl)
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err))
  }
}

export function handleSession(req, res, cfg) {
  const frontdoorUrl = getCookie(req, 'sf_frontdoor', cfg.SESSION_SECRET) || ''
  const authError = getCookie(req, 'sf_error', cfg.SESSION_SECRET) || ''

  if (authError) clearCookie(res, 'sf_error')

  res.statusCode = 200
  res.setHeader('Content-Type', 'application/json')
  res.end(JSON.stringify({ frontdoorUrl, error: authError }))
}