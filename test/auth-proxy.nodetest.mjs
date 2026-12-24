// Offline tests for auth-proxy.mjs. Ephemeral RSA/EC keys and loopback mock servers; no network.
// Run: node --test test/auth-proxy.nodetest.mjs
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { generateKeyPairSync, sign, createHmac } from 'node:crypto'
import { spawn } from 'node:child_process'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadConfig, createAuthProxyServer } from '../auth-proxy.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const API_KEY = 'sdmcp_TEST_API_KEY_0123456789abcdef'
const ISSUER = 'https://auth.example.test/application/o/sevdesk-mcp/'
const AUDIENCE = 'sevdesk-mcp'
const RESOURCE_URL = 'https://sd-mcp.example.test/mcp'
const SCOPES = 'openid email profile offline_access'

function b64u(input) {
  return Buffer.from(input).toString('base64url')
}

function makeKeypair(type) {
  if (type === 'RSA') {
    return generateKeyPairSync('rsa', { modulusLength: 2048 })
  }
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
}

function signJwt(header, payload, privateKey, dsaEncoding) {
  const h = b64u(JSON.stringify(header))
  const p = b64u(JSON.stringify(payload))
  const input = Buffer.from(`${h}.${p}`, 'ascii')
  if (header.alg === 'none') return `${h}.${p}.`
  if (header.alg === 'HS256') {
    const sig = createHmac('sha256', privateKey).update(input).digest()
    return `${h}.${p}.${b64u(sig)}`
  }
  const hashAlg = header.alg.startsWith('RS') ? `RSA-SHA${header.alg.slice(2)}` : `SHA${header.alg.slice(2)}`
  const keyArg = dsaEncoding ? { key: privateKey, dsaEncoding } : privateKey
  const sig = sign(hashAlg, input, keyArg)
  return `${h}.${p}.${b64u(sig)}`
}

const rsa1 = makeKeypair('RSA')
const rsa2 = makeKeypair('RSA')
const ec1 = makeKeypair('EC')

const jwkRsa1 = { ...rsa1.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', use: 'sig', alg: 'RS256' }
const jwkRsa2 = { ...rsa2.publicKey.export({ format: 'jwk' }), kid: 'rsa-2', use: 'sig', alg: 'RS256' }
const jwkEc1 = { ...ec1.publicKey.export({ format: 'jwk' }), kid: 'ec-1', use: 'sig', alg: 'ES256' }

let jwksKeys = [jwkRsa1, jwkEc1]
let jwksHits = 0
let oidcHits = 0
let lastUpstream = null
let upstreamServer, jwksServer, oidcServer, proxyServer
let proxyBase, jwksBase, oidcBase

const OIDC_DOC = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}authorize/`,
  token_endpoint: `${ISSUER}token/`,
  jwks_uri: `${ISSUER}jwks/`,
  code_challenge_methods_supported: ['plain', 'S256'],
}

before(async () => {
  upstreamServer = http.createServer((req, res) => {
    let body = ''
    req.on('data', (c) => (body += c))
    req.on('end', () => {
      lastUpstream = { method: req.method, url: req.url, headers: req.headers, body }
      if (req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'text/plain' })
        res.end('ok')
        return
      }
      if (req.url === '/sse') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Mcp-Session-Id': 'sess-123',
        })
        res.write('data: {"ok":true}\n\n')
        res.end()
        return
      }
      res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'sess-123' })
      res.end(JSON.stringify({ ok: true, echoed: body }))
    })
  })
  await new Promise((r) => upstreamServer.listen(0, '127.0.0.1', r))

  jwksServer = http.createServer((req, res) => {
    jwksHits += 1
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ keys: jwksKeys }))
  })
  await new Promise((r) => jwksServer.listen(0, '127.0.0.1', r))
  jwksBase = `http://127.0.0.1:${jwksServer.address().port}/jwks/`

  oidcServer = http.createServer((req, res) => {
    oidcHits += 1
    res.writeHead(200, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(OIDC_DOC))
  })
  await new Promise((r) => oidcServer.listen(0, '127.0.0.1', r))
  oidcBase = `http://127.0.0.1:${oidcServer.address().port}/.well-known/openid-configuration`

  const config = loadConfig({
    SUPERGATEWAY_API_KEY: API_KEY,
    OAUTH_ISSUER: ISSUER,
    OAUTH_AUDIENCE: AUDIENCE,
    OAUTH_RESOURCE_URL: RESOURCE_URL,
    OAUTH_JWKS_URI: jwksBase,
    OAUTH_OIDC_CONFIG_URI: oidcBase,
    OAUTH_SCOPES: SCOPES,
    PORT: '8000',
    UPSTREAM_PORT: String(upstreamServer.address().port),
  })

  proxyServer = createAuthProxyServer(config)
  await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r))
  proxyBase = `http://127.0.0.1:${proxyServer.address().port}`
})

after(() => {
  proxyServer?.close()
  upstreamServer?.close()
  jwksServer?.close()
  oidcServer?.close()
})

function validClaims(over = {}) {
  const now = Math.floor(Date.now() / 1000)
  return { iss: ISSUER, aud: AUDIENCE, sub: 'user-1', iat: now, exp: now + 300, ...over }
}

function assertUnauthorized(res, body) {
  assert.equal(res.status, 401)
  const wwwAuth = res.headers.get('www-authenticate')
  assert.ok(wwwAuth, 'missing WWW-Authenticate header')
  assert.match(wwwAuth, /resource_metadata="https:\/\/sd-mcp\.example\.test\/\.well-known\/oauth-protected-resource"/)
  assert.match(wwwAuth, /scope="openid email profile offline_access"/)
  assert.equal(res.headers.get('access-control-allow-origin'), '*')
  assert.match(res.headers.get('access-control-expose-headers') || '', /WWW-Authenticate/)
  assert.equal(body.error?.code, -32001)
}

test('public /health proxies to upstream without auth', async () => {
  lastUpstream = null
  const res = await fetch(`${proxyBase}/health`, { headers: { Authorization: 'Bearer should-be-stripped' } })
  assert.equal(res.status, 200)
  assert.equal(await res.text(), 'ok')
  assert.equal(lastUpstream.headers.authorization, undefined)
  assert.equal(lastUpstream.headers['x-api-key'], undefined)
})

test('public RFC 9728 protected resource metadata endpoints', async () => {
  for (const path of [
    '/.well-known/oauth-protected-resource',
    '/.well-known/oauth-protected-resource/mcp',
  ]) {
    const res = await fetch(`${proxyBase}${path}`)
    assert.equal(res.status, 200, path)
    assert.equal(res.headers.get('access-control-allow-origin'), '*')
    assert.deepEqual(await res.json(), {
      resource: RESOURCE_URL,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ['header'],
      scopes_supported: ['openid', 'email', 'profile', 'offline_access'],
    })
  }
})

test('public /.well-known/oauth-authorization-server proxies and caches OIDC metadata', async () => {
  const before = oidcHits
  const r1 = await fetch(`${proxyBase}/.well-known/oauth-authorization-server`)
  assert.equal(r1.status, 200)
  assert.deepEqual(await r1.json(), OIDC_DOC)
  const r2 = await fetch(`${proxyBase}/.well-known/oauth-authorization-server`)
  assert.equal(r2.status, 200)
  assert.deepEqual(await r2.json(), OIDC_DOC)
  assert.equal(oidcHits, before + 1)
})

test('OPTIONS preflight returns 204 with required CORS headers', async () => {
  const res = await fetch(`${proxyBase}/mcp`, { method: 'OPTIONS' })
  assert.equal(res.status, 204)
  assert.equal(res.headers.get('access-control-allow-origin'), '*')
  assert.match(res.headers.get('access-control-expose-headers') || '', /Mcp-Session-Id/)
  assert.match(res.headers.get('access-control-expose-headers') || '', /WWW-Authenticate/)
  assert.match(res.headers.get('access-control-allow-headers') || '', /MCP-Protocol-Version/)
})

test('static API key via X-API-Key and Bearer succeeds and injects x-api-key', async () => {
  for (const headers of [
    { 'X-API-Key': API_KEY },
    { Authorization: `Bearer ${API_KEY}` },
  ]) {
    lastUpstream = null
    const res = await fetch(`${proxyBase}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    })
    assert.equal(res.status, 200)
    assert.equal(lastUpstream.headers['x-api-key'], API_KEY)
    assert.equal(lastUpstream.headers.authorization, undefined)
  }
})

test('valid RS256 JWT succeeds, strips authorization, injects x-api-key, preserves SSE & Mcp-Session-Id', async () => {
  const jwt = signJwt({ alg: 'RS256', typ: 'JWT', kid: 'rsa-1' }, validClaims(), rsa1.privateKey)
  lastUpstream = null
  const res = await fetch(`${proxyBase}/sse`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${jwt}` },
    body: '{}',
  })
  assert.equal(res.status, 200)
  assert.equal(res.headers.get('mcp-session-id'), 'sess-123')
  assert.match(res.headers.get('content-type') || '', /text\/event-stream/)
  assert.equal(await res.text(), 'data: {"ok":true}\n\n')
  assert.equal(lastUpstream.headers['x-api-key'], API_KEY)
  assert.equal(lastUpstream.headers.authorization, undefined)
})

test('valid ES256 JWT with array audience succeeds', async () => {
  const jwt = signJwt(
    { alg: 'ES256', typ: 'JWT', kid: 'ec-1' },
    validClaims({ aud: ['other-app', AUDIENCE] }),
    ec1.privateKey,
    'ieee-p1363',
  )
  const res = await fetch(`${proxyBase}/mcp`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${jwt}` },
    body: '{}',
  })
  assert.equal(res.status, 200)
})

test('unknown kid triggers JWKS refresh and succeeds after key rotation', async () => {
  // First force cooldown to pass by waiting isn't ideal; create a dedicated proxy with cooldownMs=0 via loadConfig test.
  const cfg = loadConfig({
    SUPERGATEWAY_API_KEY: API_KEY,
    OAUTH_ISSUER: ISSUER,
    OAUTH_AUDIENCE: AUDIENCE,
    OAUTH_RESOURCE_URL: RESOURCE_URL,
    OAUTH_JWKS_URI: jwksBase,
    OAUTH_OIDC_CONFIG_URI: oidcBase,
    UPSTREAM_PORT: String(upstreamServer.address().port),
  })
  const { createJwksCache } = await import('../auth-proxy.mjs')
  const cache = createJwksCache(jwksBase, { cooldownMs: 0 })
  const srv = createAuthProxyServer(cfg, { jwksCache: cache })
  await new Promise((r) => srv.listen(0, '127.0.0.1', r))
  const base = `http://127.0.0.1:${srv.address().port}`
  try {
    // Prime cache with rsa-1 only.
    jwksKeys = [jwkRsa1, jwkEc1]
    const jwt1 = signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims(), rsa1.privateKey)
    assert.equal((await fetch(`${base}/mcp`, { method: 'POST', headers: { Authorization: `Bearer ${jwt1}` } })).status, 200)
    const hitsAfterPrime = jwksHits

    // Rotate JWKS to include rsa-2 and present jwt signed by rsa-2.
    jwksKeys = [jwkRsa1, jwkRsa2, jwkEc1]
    const jwt2 = signJwt({ alg: 'RS256', kid: 'rsa-2' }, validClaims(), rsa2.privateKey)
    const r2 = await fetch(`${base}/mcp`, { method: 'POST', headers: { Authorization: `Bearer ${jwt2}` } })
    assert.equal(r2.status, 200)
    assert.ok(jwksHits > hitsAfterPrime, 'expected JWKS refresh on unknown kid')
  } finally {
    srv.close()
    jwksKeys = [jwkRsa1, jwkEc1]
  }
})

test('rejects missing, invalid API key, and invalid JWTs with 401 + RFC 9728 header', async () => {
  const now = Math.floor(Date.now() / 1000)
  const validJwt = signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims(), rsa1.privateKey)
  const tamperedJwt = `${validJwt.slice(0, -2)}${validJwt.endsWith('AA') ? 'BB' : 'AA'}`

  const cases = [
    ['missing auth', {}],
    ['wrong x-api-key', { 'X-API-Key': 'wrong-key' }],
    ['wrong bearer', { Authorization: 'Bearer wrong-key' }],
    ['expired jwt', { Authorization: `Bearer ${signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims({ exp: now - 120 }), rsa1.privateKey)}` }],
    ['future nbf', { Authorization: `Bearer ${signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims({ nbf: now + 120 }), rsa1.privateKey)}` }],
    ['wrong iss', { Authorization: `Bearer ${signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims({ iss: 'https://evil.test/' }), rsa1.privateKey)}` }],
    ['wrong aud', { Authorization: `Bearer ${signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims({ aud: 'other-client' }), rsa1.privateKey)}` }],
    ['missing aud', { Authorization: `Bearer ${signJwt({ alg: 'RS256', kid: 'rsa-1' }, validClaims({ aud: undefined }), rsa1.privateKey)}` }],
    ['tampered sig', { Authorization: `Bearer ${tamperedJwt}` }],
    ['alg none', { Authorization: `Bearer ${signJwt({ alg: 'none', kid: 'rsa-1' }, validClaims(), '')}` }],
    ['HS256 confusion', { Authorization: `Bearer ${signJwt({ alg: 'HS256', kid: 'rsa-1' }, validClaims(), 'secret')}` }],
  ]

  for (const [name, headers] of cases) {
    const res = await fetch(`${proxyBase}/mcp`, { method: 'POST', headers })
    const body = await res.json()
    assert.doesNotThrow(() => assertUnauthorized(res, body), name)
  }
})

test('loadConfig fails closed when required OAuth env vars are missing', () => {
  assert.throws(() => loadConfig({ SUPERGATEWAY_API_KEY: API_KEY, OAUTH_ISSUER: ISSUER }), /OAUTH_AUDIENCE/)
  assert.throws(
    () => loadConfig({ SUPERGATEWAY_API_KEY: API_KEY, OAUTH_ISSUER: ISSUER, OAUTH_AUDIENCE: AUDIENCE }),
    /OAUTH_RESOURCE_URL/,
  )
  assert.throws(
    () => loadConfig({ OAUTH_ISSUER: ISSUER, OAUTH_AUDIENCE: AUDIENCE, OAUTH_RESOURCE_URL: RESOURCE_URL }),
    /SUPERGATEWAY_API_KEY/,
  )
})

test('CLI fails closed with exit 1 when OAUTH_ISSUER set without OAUTH_AUDIENCE/OAUTH_RESOURCE_URL', async () => {
  const code = await new Promise((resolve) => {
    const child = spawn(process.execPath, [join(ROOT, 'auth-proxy.mjs')], {
      env: { ...process.env, SUPERGATEWAY_API_KEY: API_KEY, OAUTH_ISSUER: ISSUER, OAUTH_AUDIENCE: '', OAUTH_RESOURCE_URL: '' },
    })
    child.on('close', resolve)
  })
  assert.equal(code, 1)
})
