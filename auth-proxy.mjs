// OAuth 2.0 / 2.1 + API key auth and discovery proxy for sevdesk-mcp.
// Node 24 built-ins only; zero npm dependencies.
// Never logs tokens, API keys, or Authorization headers.
import http from 'node:http'
import { createHash, createPublicKey, timingSafeEqual, verify } from 'node:crypto'
import { spawn } from 'node:child_process'
import { pathToFileURL } from 'node:url'

const CLOCK_SKEW_SEC = 30
const DEFAULT_JWKS_TTL_MS = 5 * 60 * 1000
const DEFAULT_JWKS_COOLDOWN_MS = 10 * 1000
const DEFAULT_OIDC_TTL_MS = 5 * 60 * 1000
const DEFAULT_FETCH_TIMEOUT_MS = 5000

const ALLOWED_ALGS = Object.freeze({
  RS256: { hash: 'RSA-SHA256', kty: 'RSA', dsaEncoding: undefined },
  RS384: { hash: 'RSA-SHA384', kty: 'RSA', dsaEncoding: undefined },
  RS512: { hash: 'RSA-SHA512', kty: 'RSA', dsaEncoding: undefined },
  ES256: { hash: 'SHA256', kty: 'EC', dsaEncoding: 'ieee-p1363' },
  ES384: { hash: 'SHA384', kty: 'EC', dsaEncoding: 'ieee-p1363' },
  ES512: { hash: 'SHA512', kty: 'EC', dsaEncoding: 'ieee-p1363' },
})

const CORS_HEADERS = Object.freeze({
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers':
    'Authorization, Content-Type, Accept, Mcp-Session-Id, X-API-Key, MCP-Protocol-Version',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, WWW-Authenticate',
})

function parseHttpUrl(value, name) {
  if (!value || typeof value !== 'string') {
    throw new Error(`${name} must be set`)
  }
  let u
  try {
    u = new URL(value)
  } catch {
    throw new Error(`${name} is not a valid URL`)
  }
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) {
    throw new Error(`${name} must be an http(s) URL without credentials`)
  }
  return u
}

function parsePort(value, fallback, name) {
  if (value === undefined || value === '') return fallback
  const n = Number(value)
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`${name} must be a valid TCP port (1-65535)`)
  }
  return n
}

export function loadConfig(env = process.env) {
  const apiKey = env.SUPERGATEWAY_API_KEY
  if (!apiKey || typeof apiKey !== 'string') {
    throw new Error('SUPERGATEWAY_API_KEY must be set')
  }
  const issuerUrl = parseHttpUrl(env.OAUTH_ISSUER, 'OAUTH_ISSUER')
  const issuer = issuerUrl.href
  const audience = env.OAUTH_AUDIENCE
  if (!audience || typeof audience !== 'string') {
    throw new Error('OAUTH_AUDIENCE must be set')
  }
  const resourceUrlObj = parseHttpUrl(env.OAUTH_RESOURCE_URL, 'OAUTH_RESOURCE_URL')
  const resourceUrl = resourceUrlObj.href
  const resourceMetadataUrl = `${resourceUrlObj.origin}/.well-known/oauth-protected-resource`

  const issuerBase = issuer.replace(/\/$/, '')
  const jwksUri = parseHttpUrl(env.OAUTH_JWKS_URI || `${issuerBase}/jwks/`, 'OAUTH_JWKS_URI').href
  const oidcConfigUri = parseHttpUrl(
    env.OAUTH_OIDC_CONFIG_URI || `${issuerBase}/.well-known/openid-configuration`,
    'OAUTH_OIDC_CONFIG_URI',
  ).href
  const scopes = (env.OAUTH_SCOPES || 'openid email profile offline_access').trim()
  const scopesList = scopes ? scopes.split(/\s+/) : []

  return {
    apiKey,
    issuer,
    audience,
    resourceUrl,
    resourceMetadataUrl,
    jwksUri,
    oidcConfigUri,
    scopes,
    scopesList,
    port: parsePort(env.PORT, 8000, 'PORT'),
    upstreamHost: '127.0.0.1',
    upstreamPort: parsePort(env.UPSTREAM_PORT, 8001, 'UPSTREAM_PORT'),
  }
}

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest()
}

export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  return timingSafeEqual(sha256(a), sha256(b))
}

function base64UrlDecode(segment) {
  if (typeof segment !== 'string' || !/^[A-Za-z0-9_-]*$/.test(segment)) {
    throw new Error('invalid base64url segment')
  }
  return Buffer.from(segment, 'base64url')
}

function parseJsonSegment(segment) {
  return JSON.parse(base64UrlDecode(segment).toString('utf8'))
}

export function createJwksCache(
  jwksUri,
  {
    ttlMs = DEFAULT_JWKS_TTL_MS,
    cooldownMs = DEFAULT_JWKS_COOLDOWN_MS,
    timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    fetchImpl = fetch,
    now = () => Date.now(),
  } = {},
) {
  let keys = []
  let expiresAt = 0
  let lastRefreshAt = 0
  let inFlight = null

  async function refresh() {
    if (inFlight) return inFlight
    inFlight = (async () => {
      const ts = now()
      lastRefreshAt = ts
      const res = await fetchImpl(jwksUri, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(timeoutMs),
      })
      if (!res.ok) {
        await res.body?.cancel()
        throw new Error(`JWKS fetch HTTP ${res.status}`)
      }
      const data = await res.json()
      if (!data || !Array.isArray(data.keys)) {
        throw new Error('JWKS response missing keys array')
      }
      const loaded = []
      for (const jwk of data.keys) {
        if (!jwk || typeof jwk !== 'object') continue
        if (jwk.use && jwk.use !== 'sig') continue
        if (jwk.kty !== 'RSA' && jwk.kty !== 'EC') continue
        try {
          const keyObject = createPublicKey({ key: jwk, format: 'jwk' })
          loaded.push({
            kid: typeof jwk.kid === 'string' ? jwk.kid : undefined,
            kty: jwk.kty,
            alg: typeof jwk.alg === 'string' ? jwk.alg : undefined,
            keyObject,
          })
        } catch {
          // Skip malformed or unsupported JWK entries.
        }
      }
      keys = loaded
      expiresAt = now() + ttlMs
      return keys
    })()
    try {
      return await inFlight
    } finally {
      inFlight = null
    }
  }

  async function getKeys({ kid, forceRefresh = false } = {}) {
    const ts = now()
    if (forceRefresh || keys.length === 0 || ts >= expiresAt) {
      if (!forceRefresh || ts - lastRefreshAt >= cooldownMs) {
        await refresh()
      }
    }
    if (kid !== undefined) {
      const matched = keys.filter((k) => k.kid === kid)
      if (matched.length > 0) return matched
      if (!forceRefresh && now() - lastRefreshAt >= cooldownMs) {
        await refresh()
        return keys.filter((k) => k.kid === kid)
      }
      return matched
    }
    return keys
  }

  return { getKeys, refresh }
}

function audienceMatches(aud, expected) {
  if (typeof aud === 'string') return aud === expected
  if (Array.isArray(aud)) return aud.includes(expected)
  return false
}

export async function verifyJwt(
  token,
  { issuer, audience, jwksCache, nowSec = () => Math.floor(Date.now() / 1000) },
) {
  if (typeof token !== 'string') return false
  const parts = token.split('.')
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) return false

  let header
  let payload
  let signature
  try {
    header = parseJsonSegment(parts[0])
    payload = parseJsonSegment(parts[1])
    signature = base64UrlDecode(parts[2])
  } catch {
    return false
  }

  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
    return false
  }

  const algSpec = typeof header.alg === 'string' ? ALLOWED_ALGS[header.alg] : undefined
  if (!algSpec) return false

  // Claim checks before cryptographic verification to reject bad tokens cheaply.
  if (payload.iss !== issuer) return false
  if (!audienceMatches(payload.aud, audience)) return false

  const now = nowSec()
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) return false
  if (now - CLOCK_SKEW_SEC >= payload.exp) return false

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) return false
    if (payload.nbf > now + CLOCK_SKEW_SEC) return false
  }

  let candidates
  try {
    candidates = await jwksCache.getKeys({
      kid: typeof header.kid === 'string' ? header.kid : undefined,
    })
  } catch {
    return false
  }

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii')
  for (const candidate of candidates) {
    if (candidate.kty !== algSpec.kty) continue
    if (candidate.alg && candidate.alg !== header.alg) continue
    try {
      const keyArg = algSpec.dsaEncoding
        ? { key: candidate.keyObject, dsaEncoding: algSpec.dsaEncoding }
        : candidate.keyObject
      if (verify(algSpec.hash, signingInput, keyArg, signature)) {
        return true
      }
    } catch {
      // Try next candidate key.
    }
  }
  return false
}

function createOidcMetadataCache(
  oidcConfigUri,
  { ttlMs = DEFAULT_OIDC_TTL_MS, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS, fetchImpl = fetch, now = () => Date.now() } = {},
) {
  let cachedBody = null
  let expiresAt = 0

  return async function getMetadata() {
    if (cachedBody !== null && now() < expiresAt) return cachedBody
    const res = await fetchImpl(oidcConfigUri, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (!res.ok) {
      await res.body?.cancel()
      throw new Error(`OIDC metadata fetch HTTP ${res.status}`)
    }
    const text = await res.text()
    JSON.parse(text) // Validate JSON before caching.
    cachedBody = text
    expiresAt = now() + ttlMs
    return cachedBody
  }
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const payload = typeof body === 'string' ? body : JSON.stringify(body)
  res.writeHead(statusCode, {
    ...CORS_HEADERS,
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(payload),
    ...extraHeaders,
  })
  res.end(payload)
}

function sendUnauthorized(res, config) {
  const wwwAuth = `Bearer realm="sd-mcp", resource_metadata="${config.resourceMetadataUrl}", scope="${config.scopes}"`
  sendJson(
    res,
    401,
    { jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized' }, id: null },
    { 'WWW-Authenticate': wwwAuth },
  )
}

function extractBearer(authHeader) {
  if (typeof authHeader !== 'string') return null
  const match = authHeader.match(/^Bearer\s+(.+)$/i)
  return match ? match[1].trim() : null
}

function proxyRequest(req, res, { host, port, headers }) {
  const upstreamReq = http.request(
    {
      host,
      port,
      method: req.method,
      path: req.url,
      headers,
    },
    (upstreamRes) => {
      const resHeaders = { ...upstreamRes.headers }
      delete resHeaders.authorization
      res.writeHead(upstreamRes.statusCode ?? 502, resHeaders)
      upstreamRes.pipe(res)
      upstreamRes.on('error', () => {
        if (!res.destroyed) res.destroy()
      })
    },
  )

  upstreamReq.on('error', () => {
    if (!res.headersSent) {
      sendJson(res, 502, { jsonrpc: '2.0', error: { code: -32000, message: 'Bad Gateway' }, id: null })
    } else if (!res.destroyed) {
      res.destroy()
    }
  })

  res.on('close', () => {
    if (!upstreamReq.destroyed) upstreamReq.destroy()
  })

  req.pipe(upstreamReq)
}

export function createAuthProxyServer(config, deps = {}) {
  const jwksCache = deps.jwksCache ?? createJwksCache(config.jwksUri, { fetchImpl: deps.fetchImpl, now: deps.nowMs })
  const getOidcMetadata =
    deps.getOidcMetadata ?? createOidcMetadataCache(config.oidcConfigUri, { fetchImpl: deps.fetchImpl, now: deps.nowMs })
  const nowSec = deps.nowSec ?? (() => Math.floor(Date.now() / 1000))
  const apiKeyHash = sha256(config.apiKey)

  const protectedResourceDoc = JSON.stringify({
    resource: config.resourceUrl,
    authorization_servers: [config.issuer],
    bearer_methods_supported: ['header'],
    scopes_supported: config.scopesList,
  })

  function isValidApiKey(candidate) {
    if (typeof candidate !== 'string' || candidate.length === 0) return false
    return timingSafeEqual(sha256(candidate), apiKeyHash)
  }

  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS_HEADERS)
      res.end()
      return
    }

    let pathname
    try {
      pathname = new URL(req.url || '/', 'http://localhost').pathname
    } catch {
      sendJson(res, 400, { error: 'Invalid URL' })
      return
    }

    if (req.method === 'GET' && pathname === '/health') {
      const headers = { ...req.headers, host: `${config.upstreamHost}:${config.upstreamPort}` }
      delete headers.authorization
      delete headers['x-api-key']
      proxyRequest(req, res, { host: config.upstreamHost, port: config.upstreamPort, headers })
      return
    }

    if (
      req.method === 'GET' &&
      (pathname === '/.well-known/oauth-protected-resource' ||
        pathname === '/.well-known/oauth-protected-resource/' ||
        pathname === '/.well-known/oauth-protected-resource/mcp' ||
        pathname === '/.well-known/oauth-protected-resource/mcp/')
    ) {
      sendJson(res, 200, protectedResourceDoc)
      return
    }

    if (req.method === 'GET' && pathname === '/.well-known/oauth-authorization-server') {
      try {
        const meta = await getOidcMetadata()
        sendJson(res, 200, meta)
      } catch {
        sendJson(res, 502, { error: 'Authorization server metadata unavailable' })
      }
      return
    }

    // Protected routes (/mcp and everything else).
    const xApiKey = req.headers['x-api-key']
    const bearer = extractBearer(req.headers.authorization)

    let authorized = false
    if (typeof xApiKey === 'string' && isValidApiKey(xApiKey)) {
      authorized = true
    } else if (bearer && isValidApiKey(bearer)) {
      authorized = true
    } else if (bearer && bearer.split('.').length === 3) {
      authorized = await verifyJwt(bearer, {
        issuer: config.issuer,
        audience: config.audience,
        jwksCache,
        nowSec,
      })
    }

    if (!authorized) {
      sendUnauthorized(res, config)
      return
    }

    const upstreamHeaders = { ...req.headers, host: `${config.upstreamHost}:${config.upstreamPort}` }
    delete upstreamHeaders.authorization
    upstreamHeaders['x-api-key'] = config.apiKey
    proxyRequest(req, res, {
      host: config.upstreamHost,
      port: config.upstreamPort,
      headers: upstreamHeaders,
    })
  })
}

async function main() {
  const config = loadConfig(process.env)

  const child = spawn(
    'supergateway',
    [
      '--stdio',
      'exec sevdesk-mcp',
      '--outputTransport',
      'streamableHttp',
      '--stateful',
      '--sessionTimeout',
      '120000',
      '--port',
      String(config.upstreamPort),
      '--host',
      config.upstreamHost,
      '--cors',
      '--healthEndpoint',
      '/health',
    ],
    {
      env: process.env,
      stdio: 'inherit',
    },
  )

  const server = createAuthProxyServer(config)

  let shuttingDown = false
  const shutdown = (signal) => {
    if (shuttingDown) return
    shuttingDown = true
    server.close(() => {
      if (!child.killed) child.kill(signal)
    })
    if (!child.killed) child.kill(signal)
  }

  process.on('SIGTERM', () => shutdown('SIGTERM'))
  process.on('SIGINT', () => shutdown('SIGINT'))

  child.on('error', (err) => {
    process.stderr.write(`auth-proxy: failed to spawn supergateway: ${err.message}\n`)
    process.exit(1)
  })

  child.on('exit', (code, signal) => {
    server.close()
    if (typeof code === 'number') process.exit(code)
    process.exit(signal ? 1 : 0)
  })

  server.listen(config.port, '0.0.0.0', () => {
    process.stderr.write(
      `auth-proxy: listening on 0.0.0.0:${config.port}, proxying to ${config.upstreamHost}:${config.upstreamPort} (issuer=${config.issuer})\n`,
    )
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`auth-proxy: FATAL: ${err.message}\n`)
    process.exit(1)
  })
}
