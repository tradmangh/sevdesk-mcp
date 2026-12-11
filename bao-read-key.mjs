// Reads the MCP client key from OpenBao (AppRole login -> KV v2 read) and prints ONLY the key to stdout.
// Diagnostics go to stderr and carry a stage plus an HTTP status or error code, never a response body,
// the key, role_id or secret_id. Exit 0 = key printed, exit 1 = no key (the caller must not start).
import { isPlainHttpAllowed } from './bao-addr.mjs'

const KV_PATH = 'secret/data/services/sevdesk-mcp'
const FIELD = 'mcp_api_key'
const ATTEMPTS = 5
const TIMEOUT_MS = 5000

const fail = (msg) => {
  process.stderr.write(`bao-read-key: ${msg}\n`)
  process.exit(1)
}

const addr = process.env.BAO_ADDR ?? ''
const roleId = process.env.BAO_ROLE_ID ?? ''
const secretId = process.env.BAO_SECRET_ID ?? ''
const retryDelayMs = Number(process.env.BAO_RETRY_DELAY_MS ?? 2000)

let base
try {
  base = new URL(addr)
} catch {
  fail('BAO_ADDR is not a valid URL')
}
if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password) {
  fail('BAO_ADDR must be an http(s) URL without credentials')
}

if (base.protocol === 'http:' && !isPlainHttpAllowed(base.hostname)) {
  fail('BAO_ADDR uses plain http to a host outside loopback, 10/8 and 172.16/12; use https or a WireGuard/Docker-local address')
}
if (!roleId || !secretId) fail('BAO_ROLE_ID and BAO_SECRET_ID are required')

class StageError extends Error {
  constructor(stage, detail, retryable) {
    super(`${stage}: ${detail}`)
    this.retryable = retryable
  }
}

// redirect: 'error' so the token header can never follow a redirect to another host.
async function call(stage, path, { method, token, body }) {
  let res
  try {
    res = await fetch(new URL(path, base), {
      method,
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: {
        ...(token ? { 'X-Vault-Token': token } : {}),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch (e) {
    throw new StageError(stage, `request failed (${e?.cause?.code ?? e?.name ?? 'error'})`, true)
  }
  if (!res.ok) {
    await res.body?.cancel()
    throw new StageError(stage, `HTTP ${res.status}`, res.status >= 500 || res.status === 429)
  }
  try {
    return await res.json()
  } catch {
    throw new StageError(stage, 'malformed response', false)
  }
}

async function readKeyOnce() {
  const login = await call('approle login', '/v1/auth/approle/login', {
    method: 'POST',
    body: { role_id: roleId, secret_id: secretId },
  })
  const token = login?.auth?.client_token
  if (typeof token !== 'string' || !token) throw new StageError('approle login', 'no token in response', false)
  try {
    const kv = await call('kv read', `/v1/${KV_PATH}`, { method: 'GET', token })
    const key = kv?.data?.data?.[FIELD]
    if (typeof key !== 'string' || !/^[\x21-\x7e]{16,}$/.test(key)) {
      throw new StageError('kv read', `field ${FIELD} missing or malformed`, false)
    }
    return key
  } finally {
    // Best effort: the token is short-lived and use-limited anyway.
    await call('token revoke', '/v1/auth/token/revoke-self', { method: 'POST', token, body: {} }).catch((e) =>
      process.stderr.write(`bao-read-key: ${e.message} (ignored)\n`),
    )
  }
}

for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
  try {
    process.stdout.write(await readKeyOnce())
    process.exit(0)
  } catch (e) {
    process.stderr.write(`bao-read-key: attempt ${attempt}/${ATTEMPTS} ${e.message}\n`)
    if (!e.retryable || attempt === ATTEMPTS) fail('giving up')
    await new Promise((r) => setTimeout(r, retryDelayMs))
  }
}
