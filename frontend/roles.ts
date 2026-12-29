/**
 * What a signed-in person may see (ROLES, set by the chart). Runs on the UI
 * server only, in front of everything that answers with data. The browser is
 * told the outcome so that it can leave out what would be refused.
 *
 * Who is asking comes from oauth2-proxy, which this server asks itself with the
 * request's own session. The identity headers a gateway adds are not enough:
 * oauth2-proxy sends no groups header for a person without groups, and one the
 * browser made up then arrives untouched. It also holds for a request that
 * reaches this server without passing the gateway.
 */
import { createHash } from 'crypto'
import { LOCAL_CLUSTER } from './clusters.ts'

type Env = NodeJS.ProcessEnv
type Headers = Record<string, string | string[] | undefined>

export interface Role {
  name: string
  groups: string[]
  users: string[]
  everyone: boolean
  clusters: string[]
  assistant: boolean
}

export interface Access {
  roles: string[]
  /** Ids, or `*` among them for all. */
  clusters: string[]
  assistant: boolean
}

export interface Identity {
  user: string
  /** As oauth2-proxy has it; every name `users` may match. */
  names: string[]
  groups: string[]
}

const KEYS = new Set(['name', 'groups', 'users', 'everyone', 'clusters', 'assistant'])

function strings(v: unknown, what: string): string[] {
  if (v === undefined || v === null) return []
  if (!Array.isArray(v) || v.some((s) => typeof s !== 'string' || !s.trim())) throw new Error(`${what} must be a list of names`)
  return v.map((s: string) => s.trim())
}

/** Absent and null are false. Anything else that is not a boolean is a mistake, not a yes. */
function flag(v: unknown, what: string): boolean {
  if (v === undefined || v === null) return false
  if (typeof v !== 'boolean') throw new Error(`${what} must be true or false`)
  return v
}

/**
 * ROLES is a JSON list. Unset: no roles, and whoever reaches the UI sees all of
 * it. Set to anything unusable, this throws and the server does not start: it
 * must not come up more open than it was asked to be.
 */
export function rolesFromEnv(env: Env, clusterIds: readonly string[]): Role[] | null {
  if (env.ROLES === undefined) return null
  let list: unknown
  try {
    list = JSON.parse(env.ROLES)
  } catch {
    throw new Error('ROLES is not valid JSON')
  }
  if (!Array.isArray(list) || !list.length) throw new Error('ROLES must be a list with at least one role')
  const known = new Set([LOCAL_CLUSTER, '*', ...clusterIds])
  const seen = new Set<string>()
  return list.map((r: Record<string, unknown>, n) => {
    const name = typeof r?.name === 'string' ? r.name.trim() : ''
    if (!name) throw new Error(`ROLES entry ${n + 1}: it needs a name`)
    const at = `ROLES "${name}": `
    if (seen.has(name)) throw new Error(`${at}the name is taken`)
    seen.add(name)
    // A limit this version does not know would be a limit nobody applies.
    const unknown = Object.keys(r).find((k) => !KEYS.has(k))
    if (unknown) throw new Error(`${at}unknown setting "${unknown}"`)
    const role: Role = {
      name,
      groups: strings(r.groups, `${at}groups`),
      users: strings(r.users, `${at}users`).map((u) => u.toLowerCase()),
      everyone: flag(r.everyone, `${at}everyone`),
      clusters: strings(r.clusters, `${at}clusters`),
      assistant: flag(r.assistant, `${at}assistant`),
    }
    if (!role.clusters.length) role.clusters = [LOCAL_CLUSTER]
    const stranger = role.clusters.find((c) => !known.has(c))
    if (stranger) throw new Error(`${at}there is no cluster "${stranger}"`)
    if (!role.everyone && !role.groups.length && !role.users.length) {
      throw new Error(`${at}it is for nobody; set groups, users or everyone`)
    }
    return role
  })
}

/** All the roles a person has, added up. */
export function accessFor(id: Identity, roles: readonly Role[]): Access {
  const mine = roles.filter((r) =>
    r.everyone || r.groups.some((g) => id.groups.includes(g)) || r.users.some((u) => id.names.includes(u)))
  return {
    roles: mine.map((r) => r.name),
    clusters: [...new Set(mine.flatMap((r) => r.clusters))],
    assistant: mine.some((r) => r.assistant),
  }
}

export const mayCluster = (a: Access, id: string): boolean => a.clusters.includes('*') || a.clusters.includes(id)

/** oauth2-proxy's answer, or null for one that names nobody (a request it lets through unauthenticated). */
export function identityFrom(body: unknown): Identity | null {
  if (!body || typeof body !== 'object') return null
  const { user, email, preferredUsername, groups } = body as Record<string, unknown>
  const names = [email, user, preferredUsername].filter((v): v is string => typeof v === 'string' && v !== '')
  if (!names.length) return null
  return {
    user: names[0],
    // Not the preferred user name: people can often choose that themselves.
    names: [email, user].filter((v): v is string => typeof v === 'string' && v !== '').map((v) => v.toLowerCase()),
    groups: Array.isArray(groups) ? groups.filter((g): g is string => typeof g === 'string') : [],
  }
}

/** Could not be found out, which is never a yes. */
export class Unavailable extends Error {}

const KEEP_MS = 30_000
const KEEP_MAX = 2000
const WAIT_MS = 5_000

/**
 * Asks oauth2-proxy who a session belongs to. An answer is kept for half a
 * minute: the UI polls, and one page makes many requests at once.
 */
export function identities(url: string, fetchImpl: typeof fetch = fetch, now: () => number = Date.now) {
  const kept = new Map<string, { until: number; who: Promise<Identity | null> }>()
  return (headers: Headers): Promise<Identity | null> => {
    const sent: Record<string, string> = { accept: 'application/json' }
    for (const name of ['cookie', 'authorization']) {
      const v = headers[name]
      if (typeof v === 'string' && v) sent[name] = v
    }
    if (!sent.cookie && !sent.authorization) return Promise.resolve(null)
    const key = createHash('sha256').update(JSON.stringify([sent.cookie, sent.authorization])).digest('hex')
    const had = kept.get(key)
    if (had && had.until > now()) return had.who
    const who = ask(url, sent, fetchImpl)
    kept.delete(key)
    // The oldest go first: a Map keeps the order in which they were added.
    for (const k of kept.keys()) {
      if (kept.size < KEEP_MAX) break
      kept.delete(k)
    }
    const entry = { until: now() + KEEP_MS, who }
    kept.set(key, entry)
    // Only an answer is worth keeping.
    who.catch(() => { if (kept.get(key) === entry) kept.delete(key) })
    return who
  }
}

async function ask(url: string, headers: Record<string, string>, fetchImpl: typeof fetch): Promise<Identity | null> {
  let res: Response
  let body: unknown
  try {
    res = await fetchImpl(url, { headers, redirect: 'error', signal: AbortSignal.timeout(WAIT_MS) })
    if (res.status === 200) body = await res.json()
    else await res.body?.cancel()
  } catch (e) {
    throw new Unavailable(`${url}: ${e instanceof Error ? e.message : e}`)
  }
  if (res.status === 200) return identityFrom(body)
  if (res.status === 401 || res.status === 403) return null
  throw new Unavailable(`${url} answered ${res.status}`)
}

/** What a request needs. null: nothing, it is a file of the app. */
export type Need = { kind: 'role' } | { kind: 'cluster'; id: string } | { kind: 'assistant' } | null

/**
 * By the start of the raw URL, which is how vite picks a proxy: `/apix` is
 * proxied as well, and `/%61pi` is not.
 */
export function needOf(url: string): Need {
  if (url.startsWith('/api')) return { kind: 'cluster', id: LOCAL_CLUSTER }
  if (url.startsWith('/llm-api')) return { kind: 'assistant' }
  if (url.startsWith('/clusters/')) return { kind: 'cluster', id: url.slice('/clusters/'.length).split(/[/?#]/)[0] }
  if (url.startsWith('/clusters.json')) return { kind: 'role' }
  return null
}

interface Req {
  method?: string
  url?: string
  headers: Headers
}
interface Res {
  statusCode: number
  setHeader(name: string, value: string): unknown
  end(body?: string): unknown
}

/** For a header: Node writes one byte per character, so UTF-8 goes in as latin1. */
const headerValue = (s: string): string =>
  // eslint-disable-next-line no-control-regex
  Buffer.from(s.replace(/[\u0000-\u001f\u007f]/g, ''), 'utf8').toString('latin1')

const accesses = new WeakMap<object, Access>()
/** What {@link roleGate} found for this request; undefined without roles. */
export const accessOf = (req: object): Access | undefined => accesses.get(req)

/** The first middleware of the server. It answers what is refused; the rest goes on. */
export function roleGate(env: Env, clusterIds: readonly string[], who?: (h: Headers) => Promise<Identity | null>) {
  const roles = rolesFromEnv(env, clusterIds)
  const url = env.SSO_USERINFO_URL?.trim()
  if (roles && !who) {
    if (!url || !/^https?:\/\//.test(url) || !URL.canParse(url)) {
      throw new Error("ROLES needs SSO_USERINFO_URL, the http(s) address of oauth2-proxy's /oauth2/userinfo")
    }
    who = identities(url)
  }
  const userHeader = env.SSO_USER_HEADER?.trim().toLowerCase()
  let warned = 0
  return async (req: Req, res: Res, next: () => void): Promise<void> => {
    const say = (status: number, body: unknown) => {
      res.statusCode = status
      res.setHeader('Content-Type', typeof body === 'string' ? 'text/plain' : 'application/json')
      res.setHeader('Cache-Control', 'no-store')
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    }
    const target = req.url ?? ''
    const own = target.split('?')[0] === '/access.json'
    if (!roles || !who) return own ? say(200, { enabled: false }) : next()
    const need = own ? { kind: 'role' as const } : needOf(target)
    if (!need) return next()

    let id: Identity | null
    try {
      id = await who(req.headers)
    } catch (e) {
      if (Date.now() - warned > 60_000) {
        warned = Date.now()
        console.error(`Roles: could not ask who is signed in, so requests are refused. ${e instanceof Error ? e.message : e}`)
      }
      return say(503, 'could not check who is signed in')
    }
    if (!id) return own ? say(200, { enabled: true, signedIn: false, roles: [], assistant: false }) : say(401, 'not signed in')

    const access = accessFor(id, roles)
    if (own) return say(200, { enabled: true, signedIn: true, user: id.user, roles: access.roles, assistant: access.assistant && mayCluster(access, LOCAL_CLUSTER) })
    const ok =
      need.kind === 'role' ? access.roles.length > 0
      : need.kind === 'cluster' ? mayCluster(access, need.id)
      // It reads the cluster it runs in, all of it.
      : access.assistant && mayCluster(access, LOCAL_CLUSTER)
    if (!ok) return say(403, access.roles.length ? 'your role does not include this' : 'you have no role here')
    // The name in the Broker's access log is the one that was checked.
    if (userHeader) req.headers[userHeader] = headerValue(id.user)
    accesses.set(req, access)
    next()
  }
}
