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
import { managesKeys } from './apiKeys.ts'
import { madeRoles, ROLES_PATH } from './madeRoles.ts'
import { LOCAL_CLUSTER } from './clusters.ts'
import { people, scimOn } from './people.ts'

type Env = NodeJS.ProcessEnv
type Headers = Record<string, string | string[] | undefined>

export interface Role {
  name: string
  groups: string[]
  users: string[]
  everyone: boolean
  clusters: string[]
  /** null: all of them. */
  namespaces: string[] | null
  assistant: boolean
  accessLog: boolean
  apiKeys: boolean
  followUps: boolean
  /** Decide on exceptions of the compliance report. Asking for one comes with `followUps`. */
  approveExceptions: boolean
  /** Make and change roles in the UI. Only for a role in the chart's values (madeRoles.ts). */
  editRoles: boolean
}

export interface Access {
  roles: string[]
  /** One per role: these namespaces (null: all) of these clusters (ids, or `*` among them for all). */
  grants: { clusters: string[]; namespaces: string[] | null; followUps: boolean; approveExceptions: boolean }[]
  assistant: boolean
  /** The Broker's access log, of the cluster this UI runs in. */
  accessLog: boolean
  /** Make and revoke keys for that cluster (apiKeys.ts). */
  apiKeys: boolean
  editRoles: boolean
}

export interface Identity {
  user: string
  /** As oauth2-proxy has it; every name `users` may match. */
  names: string[]
  groups: string[]
}

const KEYS = new Set(['name', 'groups', 'users', 'everyone', 'clusters', 'namespaces', 'assistant', 'accessLog', 'apiKeys', 'followUps', 'approveExceptions', 'editRoles'])

/** Tells a Broker which namespaces the person asking may see. Set here only (broker/src/namespace_limit.rs). */
export const NAMESPACES_HEADER = 'x-kguardian-namespaces'
/** The Broker's word that it kept to them. One from before roles had namespaces does not say it. */
export const NAMESPACES_APPLIED = 'x-kguardian-namespaces-applied'
/** As many as a Broker takes in one header. */
const NAMESPACES_MAX = 200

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

function namespacesOf(v: unknown, at: string): string[] | null {
  if (v === undefined) return null
  const list = [...new Set(strings(v, `${at}namespaces`))]
  // Rather a mistake (a template with nothing in it) than a role that sees nothing.
  if (!list.length) throw new Error(`${at}namespaces is empty; leave it out for all namespaces`)
  const bad = list.find((n) => !/^[a-z0-9-]{1,63}$/.test(n))
  if (bad) throw new Error(`${at}"${bad}" is not the name of a namespace; patterns are not supported`)
  return list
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
  const roles = list.map((r: unknown, n) => {
    const name = nameOf(r)
    if (!name) throw new Error(`ROLES entry ${n + 1}: it needs a name`)
    const at = `ROLES "${name}": `
    if (seen.has(name)) throw new Error(`${at}the name is taken`)
    seen.add(name)
    return parseRole(r, known, at)
  })
  // Whoever has all of the roles still fits in one header.
  if (tooManyNamespaces(roles)) throw new Error(`ROLES names more than ${NAMESPACES_MAX} namespaces`)
  return roles
}

const nameOf = (r: unknown): string => {
  const name = (r as Record<string, unknown> | null)?.name
  return typeof name === 'string' ? name.trim() : ''
}

export const tooManyNamespaces = (roles: readonly Role[]): boolean =>
  new Set(roles.flatMap((r) => r.namespaces ?? [])).size > NAMESPACES_MAX

/** One role, checked. `at` starts each complaint. */
export function parseRole(raw: unknown, known: ReadonlySet<string>, at: string): Role {
  const name = nameOf(raw)
  if (!name || Array.isArray(raw)) throw new Error(`${at}it needs a name`)
  const r = raw as Record<string, unknown>
  // A limit this version does not know would be a limit nobody applies.
  const unknown = Object.keys(r).find((k) => !KEYS.has(k))
  if (unknown) throw new Error(`${at}unknown setting "${unknown}"`)
  const role: Role = {
    name,
    groups: strings(r.groups, `${at}groups`),
    users: strings(r.users, `${at}users`).map((u) => u.toLowerCase()),
    everyone: flag(r.everyone, `${at}everyone`),
    clusters: strings(r.clusters, `${at}clusters`),
    namespaces: namespacesOf(r.namespaces, at),
    assistant: flag(r.assistant, `${at}assistant`),
    accessLog: flag(r.accessLog, `${at}accessLog`),
    apiKeys: flag(r.apiKeys, `${at}apiKeys`),
    followUps: flag(r.followUps, `${at}followUps`),
    approveExceptions: flag(r.approveExceptions, `${at}approveExceptions`),
    editRoles: flag(r.editRoles, `${at}editRoles`),
  }
  if (role.assistant && role.namespaces) throw new Error(`${at}the assistant reads the whole cluster; a role with namespaces cannot have it`)
  if (role.accessLog && role.namespaces) throw new Error(`${at}the access log is about the whole cluster; a role with namespaces cannot have it`)
  if (role.apiKeys && role.namespaces) throw new Error(`${at}a key can read the whole cluster; a role with namespaces cannot make them`)
  if (role.editRoles && role.namespaces) throw new Error(`${at}whoever edits roles decides about everything; a role with namespaces cannot have it`)
  if (!role.clusters.length) role.clusters = [LOCAL_CLUSTER]
  if (role.accessLog && !role.clusters.includes('*') && !role.clusters.includes(LOCAL_CLUSTER)) {
    throw new Error(`${at}the access log is that of the cluster "${LOCAL_CLUSTER}", which this role does not include`)
  }
  if (role.apiKeys && !role.clusters.includes('*') && !role.clusters.includes(LOCAL_CLUSTER)) {
    throw new Error(`${at}API keys are those of the cluster "${LOCAL_CLUSTER}", which this role does not include`)
  }
  if (role.followUps && !role.clusters.includes('*') && !role.clusters.includes(LOCAL_CLUSTER)) {
    throw new Error(`${at}follow-ups are set in the cluster "${LOCAL_CLUSTER}" only, which this role does not include`)
  }
  if (role.approveExceptions && !role.clusters.includes('*') && !role.clusters.includes(LOCAL_CLUSTER)) {
    throw new Error(`${at}exceptions are those of the cluster "${LOCAL_CLUSTER}", which this role does not include`)
  }
  if (role.editRoles && !role.clusters.includes('*') && !role.clusters.includes(LOCAL_CLUSTER)) {
    throw new Error(`${at}roles are those of the UI in the cluster "${LOCAL_CLUSTER}", which this role does not include`)
  }
  const stranger = role.clusters.find((c) => !known.has(c))
  if (stranger) throw new Error(`${at}there is no cluster "${stranger}"`)
  if (!role.everyone && !role.groups.length && !role.users.length) {
    throw new Error(`${at}it is for nobody; set groups, users or everyone`)
  }
  return role
}

/** All the roles a person has, added up. */
export function accessFor(id: Identity, roles: readonly Role[]): Access {
  const mine = roles.filter((r) =>
    r.everyone || r.groups.some((g) => id.groups.includes(g)) || r.users.some((u) => id.names.includes(u)))
  return {
    roles: mine.map((r) => r.name),
    grants: mine.map(({ clusters, namespaces, followUps, approveExceptions }) => ({ clusters, namespaces, followUps, approveExceptions })),
    assistant: mine.some((r) => r.assistant),
    accessLog: mine.some((r) => r.accessLog),
    apiKeys: mine.some((r) => r.apiKeys),
    editRoles: mine.some((r) => r.editRoles),
  }
}

const FOLLOW_UPS = /^\/workloads\/[^/]+\/[^/]+\/[^/]+\/follow-ups(\/(?:comments|ticket))?$/

const EXCEPTIONS = /^\/compliance\/exceptions(?:\/\d+\/(comments|withdraw|decision))?$/

type Write = 'followUps' | 'approveExceptions'

/**
 * The right a request (its URL as the Broker gets it) needs: to set an owner or
 * date, comment or create a ticket (broker/src/follow_ups.rs), or to ask for an
 * exception or decide on one (broker/src/risk_acceptance.rs). null: neither.
 */
function writes(method: string | undefined, url: string | undefined): Write | null {
  const path = (url ?? '').split('?')[0]
  const f = FOLLOW_UPS.exec(path)
  if (f) return method === (f[1] ? 'POST' : 'PUT') ? 'followUps' : null
  const e = method === 'POST' ? EXCEPTIONS.exec(path) : null
  return e && (e[1] === 'decision' ? 'approveExceptions' : 'followUps')
}

/**
 * Where a person has one of these rights, in the UI's own cluster: null for all
 * of it. Only by the roles that let them: seeing more with another role does not
 * widen it.
 */
export function namespacesFor(a: Access, right: Write): string[] | null {
  return namespacesIn({ ...a, grants: a.grants.filter((g) => g[right]) }, LOCAL_CLUSTER)
}

const grantsFor = (a: Access, id: string) => a.grants.filter((g) => g.clusters.includes('*') || g.clusters.includes(id))
export const mayCluster = (a: Access, id: string): boolean => grantsFor(a, id).length > 0

/** The namespaces of a cluster: null for all, and none in a cluster the person has no role for. */
export function namespacesIn(a: Access, id: string): string[] | null {
  const grants = grantsFor(a, id)
  if (grants.some((g) => !g.namespaces)) return null
  return [...new Set(grants.flatMap((g) => g.namespaces ?? []))].sort()
}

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
export type Need = { kind: 'role' } | { kind: 'cluster'; id: string } | { kind: 'assistant' } | { kind: 'roles' } | null

/**
 * By the start of the raw URL, which is how vite picks a proxy: `/apix` is
 * proxied as well, and `/%61pi` is not.
 */
export function needOf(url: string): Need {
  if (url.startsWith('/api')) return { kind: 'cluster', id: LOCAL_CLUSTER }
  if (url.startsWith('/llm-api')) return { kind: 'assistant' }
  if (url.startsWith('/clusters/')) return { kind: 'cluster', id: url.slice('/clusters/'.length).split(/[/?#]/)[0] }
  if (url.startsWith('/clusters.json')) return { kind: 'role' }
  if (url.startsWith(ROLES_PATH)) return { kind: 'roles' }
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

/**
 * Whether a request reads the access log and the person may. Without roles
 * nobody may: the log says what other people looked at, and then everyone who
 * reaches the UI could read it. `url` is the one the Broker gets, compared as it
 * is: another way to write it gets the ordinary token, which is refused there.
 */
export function readsAccessLog(req: { method?: string; url?: string }, url = req.url): boolean {
  return req.method === 'GET' && (url ?? '').split('?')[0] === '/access-log' && accessOf(req)?.accessLog === true
}

/** Whether a request makes, lists or revokes API keys and the person may. `url` is the one the Broker gets. */
export function mayManageKeys(req: { method?: string; url?: string }, url = req.url): boolean {
  return managesKeys(req.method, url) && accessOf(req)?.apiKeys === true
}

/** The right a request writes with, if the person has it somewhere. {@link applyNamespaces} says where. */
export function mayWrite(req: { method?: string; url?: string }, url = req.url): Write | null {
  const a = accessOf(req)
  const right = writes(req.method, url)
  if (!a || !right) return null
  const where = namespacesFor(a, right)
  return where === null || where.length > 0 ? right : null
}

/**
 * Puts the person's limit on a request to a cluster's Broker, and takes off
 * whatever the browser sent as one.
 */
export function applyNamespaces(req: { method?: string; url?: string; headers: Headers }, clusterId: string, url = req.url): void {
  delete req.headers[NAMESPACES_HEADER]
  const access = accessOf(req)
  const right = clusterId === LOCAL_CLUSTER ? writes(req.method, url) : null
  const list = access && (right ? namespacesFor(access, right) : namespacesIn(access, clusterId))
  // An empty one is refused by the Broker.
  if (list) req.headers[NAMESPACES_HEADER] = list.join(',')
}

/** Tells the Broker which other clusters this person may make an API key for (broker/src/api_keys.rs). */
export const KEY_CLUSTERS_HEADER = 'x-kguardian-key-clusters'

/** A key reads all of a cluster unless it is told not to, so only those this person sees whole. */
export function applyKeyClusters(req: { headers: Headers }, others: readonly string[]): void {
  const access = accessOf(req)
  req.headers[KEY_CLUSTERS_HEADER] = access ? others.filter((id) => mayCluster(access, id) && !namespacesIn(access, id)).join(',') : ''
}

/** Whether an answer may go to the browser: without a limit, or when the Broker says it kept to it. */
export function keptToNamespaces(req: { headers: Headers }, res: { statusCode?: number; headers: Headers }): boolean {
  const limit = req.headers[NAMESPACES_HEADER]
  const said = res.headers[NAMESPACES_APPLIED]
  delete res.headers[NAMESPACES_APPLIED]
  return limit === undefined || said === limit
}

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
  const hasLog = Boolean(env.BROKER_AUDIT_TOKEN?.trim())
  if (roles?.some((r) => r.accessLog) && !hasLog) {
    throw new Error('ROLES gives someone the access log, which needs BROKER_AUDIT_TOKEN')
  }
  if (roles?.some((r) => r.apiKeys) && !env.BROKER_APIKEYS_TOKEN?.trim()) {
    throw new Error('ROLES lets someone manage API keys, which needs BROKER_APIKEYS_TOKEN')
  }
  if (roles?.some((r) => r.followUps) && !env.BROKER_FOLLOWUPS_TOKEN?.trim()) {
    throw new Error('ROLES lets someone set follow-ups, which needs BROKER_FOLLOWUPS_TOKEN')
  }
  if (roles?.some((r) => r.approveExceptions) && !env.BROKER_EXCEPTIONS_TOKEN?.trim()) {
    throw new Error('ROLES lets someone approve exceptions, which needs BROKER_EXCEPTIONS_TOKEN')
  }
  const sent = roles && scimOn(env) ? people(env) : undefined
  const made = roles?.some((r) => r.editRoles) ? madeRoles(env, roles, clusterIds, fetch, sent && (() => sent.counts())) : undefined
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
    /** null: the identity provider says they are gone. */
    let person: Identity | null
    try {
      id = await who(req.headers)
      person = id && sent ? await sent.known(id) : id
    } catch (e) {
      if (Date.now() - warned > 60_000) {
        warned = Date.now()
        console.error(`Roles: could not ask who is signed in, so requests are refused. ${e instanceof Error ? e.message : e}`)
      }
      return say(503, 'could not check who is signed in')
    }
    if (!id) return own ? say(200, { enabled: true, signedIn: false, roles: [], assistant: false, accessLog: false, apiKeys: false, followUps: false, approveExceptions: false, editRoles: false }) : say(401, 'not signed in')

    // Not even a role for everyone is for somebody who is gone.
    const access = person ? accessFor(person, made ? [...roles, ...made.roles()] : roles) : accessFor(id, [])
    // It reads the cluster it runs in, all of it.
    const assistant = access.assistant && mayCluster(access, LOCAL_CLUSTER) && namespacesIn(access, LOCAL_CLUSTER) === null
    if (own) {
      const limited = [LOCAL_CLUSTER, ...clusterIds].filter((c) => mayCluster(access, c)).map((c) => [c, namespacesIn(access, c)]).filter(([, n]) => n)
      return say(200, { enabled: true, signedIn: true, user: id.user, roles: access.roles, assistant, accessLog: access.accessLog, apiKeys: access.apiKeys, editRoles: access.editRoles, followUps: namespacesFor(access, 'followUps') ?? true, approveExceptions: namespacesFor(access, 'approveExceptions') ?? true, namespaces: Object.fromEntries(limited) })
    }
    const ok =
      need.kind === 'role' ? access.roles.length > 0
      : need.kind === 'roles' ? access.editRoles
      : need.kind === 'cluster' ? mayCluster(access, need.id)
      : assistant
    if (!ok) return say(403, access.roles.length ? 'your role does not include this' : 'you have no role here')
    if (need.kind === 'roles') return made && target.split('?')[0] === ROLES_PATH ? await made.answer(req as never, id, say) : say(404, 'no such page')
    // The name in the Broker's access log is the one that was checked.
    if (userHeader) req.headers[userHeader] = headerValue(id.user)
    accesses.set(req, access)
    next()
  }
}
