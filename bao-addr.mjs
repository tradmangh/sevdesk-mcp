// The secret_id and the token travel in clear over http://, so plain http is allowed only to a literal
// IP in loopback, 10/8 (includes the WireGuard mesh 10.53-55.x) or 172.16/12 (Docker). Anything else
// (a hostname, a public or other private IP, 192.168/16) needs https. `new URL()` has already normalised
// shorthand and hex IPv4 forms, so the dotted-quad match sees the real address.
export function isPlainHttpAllowed(hostname) {
  if (hostname === '[::1]') return true
  const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(hostname)
  if (!m) return false
  const [a, b] = [Number(m[1]), Number(m[2])]
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31)
}
