#!/bin/sh
# Client auth: supergateway rejects /mcp requests without a valid key (401).
# The key is read from OpenBao (secret/services/sevdesk-mcp : mcp_api_key) at every container
# start, with a read-only AppRole (sevdesk-mcp-reader), so a key rotation in OpenBao is applied
# by a plain restart. /health stays unauthenticated for Uptime Kuma.
# Claude connector sends "Authorization: Bearer <key>" (or OAuth 2.0 JWT when OAUTH_ISSUER is set).
#
# Fail closed: if OpenBao cannot be reached or answers anything but the key, the container exits
# and never starts. There is deliberately NO fallback to a SUPERGATEWAY_API_KEY from the
# environment: a stale env var would keep accepting a key that was rotated away. Any such value
# is discarded below. Docker's restart policy retries until OpenBao is back.
#
# Required env (Coolify, runtime only): BAO_ADDR, BAO_ROLE_ID, BAO_SECRET_ID.
set +x   # a trace would print the key when it is assigned below, even under `sh -x entrypoint.sh`

unset SUPERGATEWAY_API_KEY

if [ -z "${BAO_ADDR:-}" ] || [ -z "${BAO_ROLE_ID:-}" ] || [ -z "${BAO_SECRET_ID:-}" ]; then
  echo "FATAL: BAO_ADDR, BAO_ROLE_ID and BAO_SECRET_ID must be set; refusing to start unauthenticated." >&2
  exit 1
fi

HERE=$(cd "$(dirname "$0")" && pwd)

# stdout of the helper is the key and nothing else; it never reaches argv or a log.
SUPERGATEWAY_API_KEY=$(node "$HERE/bao-read-key.mjs") || {
  echo "FATAL: could not read the API key from OpenBao; refusing to start." >&2
  exit 1
}
if [ -z "$SUPERGATEWAY_API_KEY" ]; then
  echo "FATAL: OpenBao returned an empty API key; refusing to start." >&2
  exit 1
fi
export SUPERGATEWAY_API_KEY

# The server and its child do not need the AppRole credentials.
unset BAO_ADDR BAO_ROLE_ID BAO_SECRET_ID

if [ -n "${OAUTH_ISSUER:-}" ]; then
  exec node "$HERE/auth-proxy.mjs"
fi

exec supergateway \
  --stdio "exec sevdesk-mcp" \
  --outputTransport streamableHttp \
  --stateful \
  --sessionTimeout 120000 \
  --port 8000 \
  --host 0.0.0.0 \
  --cors \
  --healthEndpoint /health
