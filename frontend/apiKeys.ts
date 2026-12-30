/**
 * API keys, for programs outside the cluster (broker/src/api_keys.rs). Runs on
 * the UI server only.
 *
 * `/v1/…` is the Broker's API for them. It is the one path here that is open
 * without a sign-in, so it takes API keys only: kguardian's own tokens, which
 * can do more, do not work from outside. The Broker checks the key, and what
 * the caller says about itself is dropped.
 *
 * `/v1/clusters` lists the clusters a key is for, and `/v1/clusters/<id>/…`
 * reads another one: this cluster's Broker says what the key is, and the other
 * one is asked with its own token, for the key's namespaces only.
 *
 * Making and revoking keys goes through `/api/api-keys`, for people whose role
 * includes it (roles.ts).
 */
import type { IncomingMessage, ServerResponse } from 'http'
import type { ProxyOptions } from 'vite'

type Env = NodeJS.ProcessEnv

/** Not `/v1x`, which is a page of the app. */
export const V1 = '^/v1/'
const isV1 = (url: string | undefined) => /^\/v1(?:[/?#]|$)/.test(url ?? '')
const KEY = /^[Bb]earer kgk_[0-9a-f]{64}$/
/** The Broker answers these to anyone, without looking at a key: for the kubelet and Prometheus. */
const OPEN = /^\/(?:metrics|health)(?:[/?#]|$)/

export const apiKeysOn = (env: Env = process.env): boolean => env.API_KEYS?.trim().toLowerCase() === 'true'

interface Req {
  method?: string
  url?: string
  headers: Record<string, string | string[] | undefined>
}
interface Res {
  statusCode: number
  writableEnded?: boolean
  setHeader(name: string, value: string): unknown
  end(body?: string): unknown
}

function say(res: Res, status: number, message: string): void {
  res.statusCode = status
  res.setHeader('Content-Type', 'text/plain')
  res.setHeader('Cache-Control', 'no-store')
  if (status === 401) res.setHeader('WWW-Authenticate', 'Bearer')
  res.end(message)
}

/** What of a Broker's answer goes to the holder of a key. */
export function forPrograms(proxyRes: IncomingMessage, res: ServerResponse): void {
  const status = proxyRes.statusCode ?? 0
  if (status >= 500) {
    // Its text can name things in the cluster. Ended here, so vite sends none of it.
    const again = proxyRes.headers['retry-after']
    if (again) res.setHeader('Retry-After', again)
    say(res, status <= 599 ? status : 502, status === 503 ? 'the Broker is busy or cannot check API keys right now' : 'the Broker could not answer this')
    proxyRes.resume()
    return
  }
  // Somebody's cluster: not for a cache on the way.
  proxyRes.headers['cache-control'] = 'no-store'
  // Any page may ask; without a key it learns nothing. But keys do not
  // belong into pages, so this does not invite them.
  for (const name of Object.keys(proxyRes.headers)) if (name.startsWith('access-control-')) delete proxyRes.headers[name]
}

/** Without keys there is no such path. Vite would answer with the app's page and 200. */
export function noV1(env: Env = process.env) {
  const on = apiKeysOn(env)
  return (req: Req, res: Res, next: () => void): void => {
    if (!isV1(req.url) || (on && req.url!.startsWith('/v1/'))) return next()
    say(res, 404, on ? 'the API is under /v1/' : 'API keys are off')
  }
}

/** The name and limits of the key behind a request to another cluster. Only this file puts one here. */
export interface V1Key { name: string; namespaces: string[] | null }
const keys = new WeakMap<object, V1Key>()
export const v1KeyOf = (req: object): V1Key | undefined => keys.get(req)

/** Of the cluster itself, not of what runs in it. The other Broker would refuse it too, unless its token is too strong. */
export const NOT_ELSEWHERE = /^\/(?:access-log|api-keys?|ui-roles|scim)(?:[/?#]|$)/
const ASK_MS = 10_000
const isNames = (v: unknown): v is string[] => Array.isArray(v) && v.every((n) => typeof n === 'string')

/**
 * Answers `/v1/clusters`, and turns `/v1/clusters/<id>/…` into a request for that
 * cluster's proxy once the key is known to be for it.
 */
export function v1Clusters(env: Env, clusters: readonly { id: string; name: string }[], decide: Decide) {
  const broker = (env.VITE_API_URL || 'http://localhost:9090').replace(/\/$/, '')
  const [local] = clusters
  const answerOne = async (req: Req, res: Res, next: () => void): Promise<void> => {
    const m = /^\/v1\/clusters(?:\/([^/?#]*)(\/[^?#]*)?)?(\?.*)?$/.exec(req.url ?? '')
    if (!m || !apiKeysOn(env)) return next()
    const [, id, path = '/', query = ''] = m
    const auth = req.headers.authorization
    if (typeof auth !== 'string' || !KEY.test(auth)) return say(res, 401, 'send an API key: Authorization: Bearer kgk_…')
    if (id === local.id) {
      // This one: the same as without the cluster in the path.
      req.url = `/v1${path}${query}`
      return next()
    }
    const list = id === undefined || id === ''
    const d = req.method === 'HEAD' ? { allow: false as const, status: 405, reason: 'HEAD is not supported' } : decide(req.method, list ? '/' : path)
    if (!d.allow) return say(res, d.status, d.reason)
    if (list && req.method !== 'GET') return say(res, 405, 'this only reads')
    if (!list && (OPEN.test(path) || NOT_ELSEWHERE.test(path))) return say(res, 404, 'not part of the API of another cluster')

    // For the access log. The last one counts, as it does for the Broker.
    const namespace = new URLSearchParams(query).getAll('namespace').at(-1)
    // Asked every time: a key that was revoked ends here as well.
    const why = list ? '' : `?${new URLSearchParams({ cluster: id.slice(0, 64), path: path.slice(0, 500), ...(namespace && { namespace: namespace.slice(0, 64) }) })}`
    let answer: Response
    let key: { name?: unknown; namespaces?: unknown; clusters?: unknown }
    try {
      answer = await fetch(`${broker}/api-key${why}`, { headers: { authorization: auth }, redirect: 'error', signal: AbortSignal.timeout(ASK_MS) })
      key = answer.ok ? ((await answer.json()) as typeof key | null) ?? {} : {}
    } catch {
      return say(res, 502, 'the Broker could not be asked about this key')
    }
    if (!answer.ok) {
      void answer.body?.cancel().catch(() => {})
      const again = answer.headers.get('retry-after')
      if (again) res.setHeader('Retry-After', again)
      if (answer.status === 403) return say(res, 403, 'this key is not for that cluster')
      if (answer.status === 401) return say(res, 401, 'this API key is wrong, expired or revoked')
      if (answer.status === 429) return say(res, 429, 'too many requests with this API key')
      if (answer.status === 503) return say(res, 503, 'the Broker is busy or cannot check API keys right now')
      return say(res, 502, answer.status === 404 ? 'this Broker is too old for keys to other clusters' : 'the Broker could not be asked about this key')
    }
    const { name, namespaces, clusters: also } = key
    if (typeof name !== 'string' || !isNames(also) || !(namespaces === null || isNames(namespaces))) return say(res, 502, 'the Broker gave no usable answer about this key')
    if (list) {
      const items = clusters.filter((c) => c === local || also.includes(c.id)).map(({ id, name }) => ({ id, name }))
      res.statusCode = 200
      res.setHeader('Content-Type', 'application/json')
      res.setHeader('Cache-Control', 'no-store')
      res.end(JSON.stringify({ items }))
      return
    }
    // The same for one that does not exist: it is not this key's to know.
    if (!also.includes(id) || !clusters.some((c) => c.id === id)) return say(res, 403, 'this key is not for that cluster')
    keys.set(req, { name, namespaces })
    req.url = `/clusters/${id}/api${path}${query}`
    next()
  }
  return (req: Req, res: Res, next: () => void): void => {
    answerOne(req, res, next).catch(() => say(res, 502, 'this could not be answered'))
  }
}

type Decide = (method: string | undefined, url: string | undefined) => { allow: true } | { allow: false; status: number; reason: string }

/**
 * The `/v1/` proxy. `decide` says which requests go to a Broker at all: the
 * same as for the UI, so reads only.
 */
export function v1Proxy(env: Env, decide: Decide): Record<string, ProxyOptions> {
  if (!apiKeysOn(env)) return {}
  const path = (url: string | undefined) => (url ?? '').slice('/v1'.length)
  return {
    [V1]: {
      target: env.VITE_API_URL || 'http://localhost:9090',
      changeOrigin: true,
      timeout: 60_000,
      proxyTimeout: 60_000,
      rewrite: path,
      bypass: (req, res) => {
        if (!res) return false
        const refuse = (status: number, reason: string) => {
          say(res as Res, status, reason)
          return req.url ?? '/'
        }
        const auth = req.headers.authorization
        if (!auth || !KEY.test(auth)) return refuse(401, 'send an API key: Authorization: Bearer kgk_…')
        if (OPEN.test(path(req.url))) return refuse(404, 'not part of the API')
        // The Broker logs what it answers, and a HEAD would not get that far.
        const d = req.method === 'HEAD' ? { allow: false as const, status: 405, reason: 'HEAD is not supported' } : decide(req.method, path(req.url))
        if (!d.allow) return refuse(d.status, d.reason)
        // Only what a read needs. The Broker drops the rest itself too.
        for (const name of Object.keys(req.headers)) if (!SENT.has(name)) delete req.headers[name]
        return undefined
      },
      configure: (proxy) => {
        proxy.on('proxyRes', (proxyRes: IncomingMessage, _req: IncomingMessage, res: ServerResponse) => forPrograms(proxyRes, res))
      },
    },
  }
}

const SENT = new Set(['host', 'authorization', 'accept', 'accept-encoding', 'content-type', 'content-length', 'transfer-encoding', 'if-none-match', 'connection'])

/** `/api-keys`, or `/api-keys/12`, as the Broker gets it. */
const MANAGE = /^\/api-keys(?:\/[0-9]{1,18})?$/

/**
 * Whether a request (its URL as the Broker gets it) manages keys, in a way
 * the UI does.
 */
export function managesKeys(method: string | undefined, url: string | undefined): boolean {
  const path = (url ?? '').split('?')[0]
  if (!MANAGE.test(path)) return false
  return path === '/api-keys' ? method === 'GET' || method === 'POST' : method === 'DELETE'
}

/**
 * Whether a write comes from the UI's own page. The session cookie also goes
 * along with a request that a page on a sibling host makes.
 */
export function fromOwnPage(headers: Req['headers']): boolean {
  const site = headers['sec-fetch-site']
  if (site !== undefined) return site === 'same-origin'
  const origin = headers.origin
  if (typeof origin !== 'string') return origin === undefined
  return URL.canParse(origin) && new URL(origin).host === headers.host
}
