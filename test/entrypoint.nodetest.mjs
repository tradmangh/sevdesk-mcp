// Offline tests for entrypoint.sh + bao-read-key.mjs (XPO-451). Loopback fake OpenBao and a stub
// `supergateway` on PATH; no network, no real OpenBao. Run: node --test test/
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, chmodSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isPlainHttpAllowed } from '../bao-addr.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const KEY = 'K3y-SENTINEL-0123456789abcdef'
const ROLE_ID = 'role-id-SENTINEL'
const SECRET_ID = 'secret-id-SENTINEL'
const TOKEN = 's.TOKEN-SENTINEL'
const STALE = `stale-${randomBytes(12).toString('hex')}`
const BODY_SENTINEL = 'BODY-SENTINEL-do-not-log'

let tmp, binDir, outFile, server, baseUrl
let handler
let requests

before(async () => {
  tmp = mkdtempSync(join(tmpdir(), 'xpo451-'))
  binDir = join(tmp, 'bin')
  outFile = join(tmp, 'server-ran.txt')
  const stub = join(binDir, 'supergateway')
  mkdirSync(binDir)
  writeFileSync(
    stub,
    `#!/bin/sh\n{ echo "KEY=\${SUPERGATEWAY_API_KEY-<unset>}"; echo "ADDR=\${BAO_ADDR-<unset>}"; echo "ROLE=\${BAO_ROLE_ID-<unset>}"; echo "SID=\${BAO_SECRET_ID-<unset>}"; echo "ARGV=$*"; } > "${outFile}"\n`,
  )
  chmodSync(stub, 0o755)
  server = http.createServer((req, res) => {
    let raw = ''
    req.on('data', (c) => (raw += c))
    req.on('end', () => {
      requests.push({ method: req.method, url: req.url, token: req.headers['x-vault-token'], body: raw })
      handler(req, res, raw)
    })
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  baseUrl = `http://127.0.0.1:${server.address().port}`
})

after(() => {
  server.close()
  rmSync(tmp, { recursive: true, force: true })
})

const json = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(obj))
}

function happyHandler(over = {}) {
  return (req, res) => {
    if (req.url === '/v1/auth/approle/login') return json(res, 200, { auth: { client_token: TOKEN } })
    if (req.url === '/v1/secret/data/services/sevdesk-mcp') return json(res, 200, over.kv ?? { data: { data: { mcp_api_key: KEY, other: 'x' } } })
    if (req.url === '/v1/auth/token/revoke-self') return json(res, 204, {})
    return json(res, 404, {})
  }
}

function run(env = {}, { trace = false } = {}) {
  if (existsSync(outFile)) rmSync(outFile)
  requests = []
  return new Promise((resolve) => {
    const child = spawn('sh', [...(trace ? ['-x'] : []), join(ROOT, 'entrypoint.sh')], {
      env: {
        PATH: `${binDir}:${process.env.PATH}`,
        BAO_ADDR: baseUrl,
        BAO_ROLE_ID: ROLE_ID,
        BAO_SECRET_ID: SECRET_ID,
        BAO_RETRY_DELAY_MS: '10',
        ...env,
      },
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (d) => (stdout += d))
    child.stderr.on('data', (d) => (stderr += d))
    child.on('close', (code) => resolve({ code, stdout, stderr, ran: existsSync(outFile) ? readFileSync(outFile, 'utf8') : null }))
  })
}

const noLeak = (r) => {
  const all = r.stdout + r.stderr
  for (const s of [KEY, SECRET_ID, ROLE_ID, TOKEN, BODY_SENTINEL, STALE]) assert.ok(!all.includes(s), `output leaked ${s}`)
}

test('happy path: key from OpenBao is exported, BAO_* is scrubbed, nothing leaks', async () => {
  handler = happyHandler()
  const r = await run()
  assert.equal(r.code, 0, r.stderr)
  assert.match(r.ran, new RegExp(`^KEY=${KEY}$`, 'm'))
  assert.match(r.ran, /^ADDR=<unset>$/m)
  assert.match(r.ran, /^ROLE=<unset>$/m)
  assert.match(r.ran, /^SID=<unset>$/m)
  assert.ok(!r.ran.split('\n').find((l) => l.startsWith('ARGV=')).includes(KEY), 'key must not be in argv')
  assert.ok(r.ran.includes('--healthEndpoint /health'))
  noLeak(r)
})

test('happy path: correct login body, KV path, token header, token revoked', async () => {
  handler = happyHandler()
  await run()
  assert.deepEqual(
    requests.map((q) => `${q.method} ${q.url}`),
    ['POST /v1/auth/approle/login', 'GET /v1/secret/data/services/sevdesk-mcp', 'POST /v1/auth/token/revoke-self'],
  )
  assert.deepEqual(JSON.parse(requests[0].body), { role_id: ROLE_ID, secret_id: SECRET_ID })
  assert.equal(requests[1].token, TOKEN)
  assert.equal(requests[2].token, TOKEN)
})

test('sh -x tracing does not print the key', async () => {
  handler = happyHandler()
  const r = await run({}, { trace: true })
  assert.equal(r.code, 0, r.stderr)
  noLeak(r)
})

test('fail closed: OpenBao unreachable, stale env key is NOT used', async () => {
  handler = happyHandler()
  const r = await run({ BAO_ADDR: 'http://127.0.0.1:1', SUPERGATEWAY_API_KEY: STALE })
  assert.equal(r.code, 1)
  assert.equal(r.ran, null, 'server must not start')
  assert.ok(!(r.stdout + r.stderr).includes(STALE))
})

test('fail closed: login 403 with a body, body is never logged and server does not start', async () => {
  handler = (req, res) => json(res, 403, { errors: [`${BODY_SENTINEL} source address 10.0.0.9 not in CIDR`] })
  const r = await run({ SUPERGATEWAY_API_KEY: STALE })
  assert.equal(r.code, 1)
  assert.equal(r.ran, null)
  assert.match(r.stderr, /approle login: HTTP 403/)
  assert.equal(requests.length, 1, '403 is not retried')
  noLeak(r)
})

test('fail closed: KV 403 (policy) is not retried and the token is still revoked', async () => {
  handler = (req, res) => {
    if (req.url === '/v1/auth/approle/login') return json(res, 200, { auth: { client_token: TOKEN } })
    if (req.url === '/v1/auth/token/revoke-self') return json(res, 204, {})
    return json(res, 403, { errors: [BODY_SENTINEL] })
  }
  const r = await run()
  assert.equal(r.code, 1)
  assert.equal(r.ran, null)
  assert.match(r.stderr, /kv read: HTTP 403/)
  assert.ok(requests.some((q) => q.url === '/v1/auth/token/revoke-self'))
  noLeak(r)
})

test('fail closed: field missing', async () => {
  handler = happyHandler({ kv: { data: { data: { other: 'x' } } } })
  const r = await run()
  assert.equal(r.code, 1)
  assert.equal(r.ran, null)
  assert.match(r.stderr, /field mcp_api_key missing or malformed/)
})

test('fail closed: key too short or with whitespace is rejected', async () => {
  for (const bad of ['short', 'has space in it 0123456789', '']) {
    handler = happyHandler({ kv: { data: { data: { mcp_api_key: bad } } } })
    const r = await run()
    assert.equal(r.code, 1, bad)
    assert.equal(r.ran, null)
  }
})

test('fail closed: required env missing', async () => {
  handler = happyHandler()
  for (const name of ['BAO_ADDR', 'BAO_ROLE_ID', 'BAO_SECRET_ID']) {
    const r = await run({ [name]: '' })
    assert.equal(r.code, 1, name)
    assert.equal(r.ran, null)
    assert.match(r.stderr, /must be set/)
  }
})

test('fail closed: BAO_ADDR with embedded credentials is refused', async () => {
  handler = happyHandler()
  const r = await run({ BAO_ADDR: 'http://user:pw@127.0.0.1:1' })
  assert.equal(r.code, 1)
  assert.equal(r.ran, null)
  assert.ok(!(r.stdout + r.stderr).includes('pw@'))
})

test('retry: transient 503 on login then success', async () => {
  let n = 0
  const ok = happyHandler()
  handler = (req, res, raw) => (req.url === '/v1/auth/approle/login' && n++ < 2 ? json(res, 503, {}) : ok(req, res, raw))
  const r = await run()
  assert.equal(r.code, 0, r.stderr)
  assert.match(r.ran, new RegExp(`^KEY=${KEY}$`, 'm'))
})

test('retry: persistent 503 gives up and fails closed', async () => {
  handler = (req, res) => json(res, 503, {})
  const r = await run()
  assert.equal(r.code, 1)
  assert.equal(r.ran, null)
  assert.equal(requests.length, 5)
})

test('redirects are not followed (token never leaves BAO_ADDR)', async () => {
  handler = (req, res) => {
    res.writeHead(307, { Location: 'http://127.0.0.1:1/steal' })
    res.end()
  }
  const r = await run()
  assert.equal(r.code, 1)
  assert.equal(r.ran, null)
})

test('revoke-self failure does not block startup', async () => {
  const ok = happyHandler()
  handler = (req, res, raw) => (req.url === '/v1/auth/token/revoke-self' ? json(res, 500, {}) : ok(req, res, raw))
  const r = await run()
  assert.equal(r.code, 0, r.stderr)
  assert.match(r.ran, new RegExp(`^KEY=${KEY}$`, 'm'))
  noLeak(r)
})

test('plain http is allowed only for loopback, 10/8 and 172.16/12', () => {
  for (const h of ['127.0.0.1', '127.8.9.10', '[::1]', '10.0.0.1', '10.53.0.1', '10.255.255.255', '172.16.0.1', '172.20.1.2', '172.31.255.255']) {
    assert.equal(isPlainHttpAllowed(h), true, h)
  }
  for (const h of ['172.15.0.1', '172.32.0.1', '192.168.0.10', '169.254.169.254', '11.0.0.1', '8.8.8.8', '100.64.0.1', 'localhost', 'openbao.x.xpo.at', '10.53.0.1.evil.example', '[2001:db8::1]', '[::ffff:8.8.8.8]', '']) {
    assert.equal(isPlainHttpAllowed(h), false, h)
  }
  // shorthand and hex forms are normalised by URL() before the check
  assert.equal(isPlainHttpAllowed(new URL('http://0x0a350001:8200').hostname), true)
  assert.equal(isPlainHttpAllowed(new URL('http://0x08080808:8200').hostname), false)
})

test('fail closed: plain http to a non-private host is refused before any request or login', async () => {
  handler = happyHandler()
  for (const addr of ['http://8.8.8.8:8200', 'http://192.168.0.10:8200', 'http://openbao.x.xpo.at:8200', 'http://172.32.0.1:8200']) {
    const r = await run({ BAO_ADDR: addr, SUPERGATEWAY_API_KEY: STALE })
    assert.equal(r.code, 1, addr)
    assert.equal(r.ran, null, 'server must not start')
    assert.match(r.stderr, /plain http to a host outside loopback/, addr)
    assert.equal(requests.length, 0)
    noLeak(r)
  }
})

test('https to a non-private host passes the transport check', async () => {
  handler = happyHandler()
  // 127.0.0.1:1 refuses the connection, so this fails later at the request, not at the address check.
  const r = await run({ BAO_ADDR: 'https://127.0.0.1:1', BAO_RETRY_DELAY_MS: '1' })
  assert.equal(r.code, 1)
  assert.ok(!r.stderr.includes('plain http'))
  assert.match(r.stderr, /approle login: request failed/)
})
