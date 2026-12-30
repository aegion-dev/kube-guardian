/**
 * Other clusters this UI shows, each through its own Broker. Runs on the UI
 * server only (vite.config.ts); the browser learns their ids and names.
 *
 * What a cluster sends back is not trusted by the others: whoever controls its
 * Broker must not be able to run a script on this page, set a cookie for it,
 * or be handed the session cookie of the person looking.
 */

/** The id of the cluster this UI runs in. Its Broker is at /api. */
export const LOCAL_CLUSTER = 'primary'
export const CLUSTER_ID = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/

/** What may go in an Authorization header; see BEARER_TOKEN in vite.config.ts. */
const TOKEN = /^[\x21-\x7e]{1,1024}$/

export interface RemoteCluster {
  id: string
  name: string
  url: string
  /** Server only. */
  token?: string
  /** PEM of the CA that signed the Broker's certificate. */
  ca?: string
}

/**
 * CLUSTERS is a JSON list of `{ id, name, url, allowHttp }`, written by the
 * chart. The token and CA of entry N come from CLUSTER_N_TOKEN and
 * CLUSTER_N_CA. Throws on anything unusable, so that the server does not start
 * and show a cluster it cannot reach or, worse, the wrong one.
 */
export function clustersFromEnv(env: NodeJS.ProcessEnv = process.env): RemoteCluster[] {
  const raw = env.CLUSTERS?.trim()
  if (!raw) return []
  let list: unknown
  try {
    list = JSON.parse(raw)
  } catch {
    throw new Error('CLUSTERS is not valid JSON')
  }
  if (!Array.isArray(list)) throw new Error('CLUSTERS must be a list')
  const seen = new Set([LOCAL_CLUSTER])
  return list.map((entry: Record<string, unknown>, n) => {
    const bad = (why: string) => new Error(`CLUSTERS entry ${n + 1}: ${why}`)
    const id = String(entry?.id ?? '')
    if (!CLUSTER_ID.test(id)) throw bad('id must be lower-case letters, digits and dashes, at most 63')
    if (seen.has(id)) throw bad(`the id "${id}" is taken`)
    seen.add(id)
    let url: URL
    try {
      url = new URL(String(entry.url ?? ''))
    } catch {
      throw bad('url is not a URL')
    }
    if (!['http:', 'https:'].includes(url.protocol)) throw bad('url must start with https://')
    if (url.username || url.password || url.search || url.hash) throw bad('url takes a host and a path only')
    if (url.protocol === 'http:' && entry.allowHttp !== true) {
      throw bad('url is http, which sends the token and the data unencrypted; use https, or set allowHttp')
    }
    const token = env[`CLUSTER_${n}_TOKEN`]?.trim() || undefined
    if (token && !TOKEN.test(token)) throw bad('its token is not usable as a bearer token')
    return {
      id,
      name: String(entry.name || id).slice(0, 63),
      url: url.href.replace(/\/$/, ''),
      token,
      ca: env[`CLUSTER_${n}_CA`]?.trim() || undefined,
    }
  })
}

/** What GET /clusters.json answers: no addresses. */
export function clusterList(remote: RemoteCluster[], env: NodeJS.ProcessEnv = process.env) {
  const local = { id: LOCAL_CLUSTER, name: env.CLUSTER_NAME?.trim() || 'Primary' }
  return [local, ...remote.map(({ id, name }) => ({ id, name }))]
}

/** `/clusters/<id>/api`, where a cluster's Broker is reached. */
export const clusterPrefix = (id: string) => `/clusters/${id}/api`

type Headers = Record<string, string | string[] | undefined>

/** Request headers another cluster gets. Not among them: cookies, and what an SSO proxy adds. */
const SENT = new Set([
  'accept', 'accept-encoding', 'content-type', 'content-length', 'transfer-encoding',
  'if-none-match', 'if-modified-since', 'x-kguardian-user', 'x-kguardian-namespaces',
])

export function onlySentHeaders(headers: Headers, token: string | undefined): void {
  for (const name of Object.keys(headers)) if (!SENT.has(name)) delete headers[name]
  // Never one that came with the request.
  delete headers.authorization
  if (token) headers.authorization = `Bearer ${token}`
}

/** Response headers kept from another cluster. */
const KEPT = new Set([
  'content-length', 'content-encoding', 'transfer-encoding', 'content-disposition', 'etag', 'last-modified',
  'date', 'vary', 'retry-after',
])
/** Data only. With nosniff a browser runs none of these as a script or shows them as a page. */
const DATA_TYPE = /^(application\/([\w.-]+\+)?(json|yaml|x-yaml|x-ndjson)|text\/(plain|csv|yaml))\s*(;|$)/i

export function onlyData(headers: Headers): void {
  const type = String(headers['content-type'] ?? '')
  for (const name of Object.keys(headers)) {
    if (!KEPT.has(name) && !name.startsWith('x-kguardian-')) delete headers[name]
  }
  headers['content-type'] = DATA_TYPE.test(type) ? type : 'application/octet-stream'
  headers['x-content-type-options'] = 'nosniff'
  headers['content-security-policy'] = "default-src 'none'; sandbox"
  headers['cache-control'] = 'no-store'
}
