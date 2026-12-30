/**
 * Roles made in the UI, next to those in the chart's values. The Broker keeps
 * them (broker/src/ui_roles.rs); what they mean is decided here and in roles.ts.
 *
 * The chart's roles stay as they are and can only be changed there, and only
 * one of those can let someone in here (`editRoles`). So a mistake made here
 * locks nobody out who could undo it, and taking `editRoles` out of the values
 * ends all roles made here.
 */
import { fromOwnPage } from './apiKeys.ts'
import { LOCAL_CLUSTER } from './clusters.ts'
import { parseRole, tooManyNamespaces, type Identity, type Role } from './roles.ts'

type Env = NodeJS.ProcessEnv
type Headers = Record<string, string | string[] | undefined>
interface Req extends AsyncIterable<unknown> { method?: string; url?: string; headers: Headers }
interface Row { id: number; name: string; role: unknown; changedBy: string; changedAt: string }
type Say = (status: number, body: unknown) => void

const READ_MS = 15_000
const WAIT_MS = 10_000
const BODY_MAX = 64 * 1024
/** The path of the page's own requests. */
export const ROLES_PATH = '/roles.json'

const isRow = (r: unknown): r is Row => {
  const { id, name } = (r ?? {}) as Record<string, unknown>
  return Number.isInteger(id) && typeof name === 'string'
}
const text = (e: unknown) => (e instanceof Error ? e.message : 'something unexpected')

export interface MadeRoles {
  /** Those that can be used, in the chart's own form. */
  roles(): readonly Role[]
  /** Answers {@link ROLES_PATH} for someone who may edit roles. */
  answer(req: Req, who: Identity, say: Say): Promise<void>
  /** Reads them again; for a test. */
  read(): Promise<void>
}

export function madeRoles(env: Env, fixed: readonly Role[], clusterIds: readonly string[], fetchImpl: typeof fetch = fetch, sent?: () => unknown): MadeRoles {
  const token = env.BROKER_ROLES_TOKEN?.trim()
  if (!token) throw new Error('ROLES lets someone edit roles, which needs BROKER_ROLES_TOKEN')
  // As in vite.config.ts. fetch would name the token when it refuses it.
  if (!/^[\x21-\x7e]{1,1024}$/.test(token)) throw new Error('BROKER_ROLES_TOKEN is not usable as a bearer token: it must be printable ASCII with no spaces, at most 1024 characters')
  const url = `${(env.VITE_API_URL || 'http://localhost:9090').replace(/\/$/, '')}/ui-roles`
  const known = new Set([LOCAL_CLUSTER, '*', ...clusterIds])
  // A right nobody here holds a token for would be one that does nothing.
  const can = {
    accessLog: Boolean(env.BROKER_AUDIT_TOKEN?.trim()),
    apiKeys: Boolean(env.BROKER_APIKEYS_TOKEN?.trim()),
    followUps: Boolean(env.BROKER_FOLLOWUPS_TOKEN?.trim()),
    approveExceptions: Boolean(env.BROKER_EXCEPTIONS_TOKEN?.trim()),
  }
  const taken = new Set(fixed.map((r) => r.name))

  const parse = (raw: unknown): Role => {
    if ((raw as { editRoles?: unknown } | null)?.editRoles) throw new Error('only a role in the chart\'s values can let someone edit roles')
    const role = parseRole(raw, known, '')
    if (role.name === '.' || role.name === '..') throw new Error('a name cannot be only dots')
    if (taken.has(role.name)) throw new Error('the chart\'s values have a role with this name')
    for (const [right, has] of Object.entries(can)) {
      if (role[right as keyof typeof can] && !has) throw new Error(`${right} is not set up here: no role in the chart's values has it`)
    }
    return role
  }

  let rows: (Row & { problem?: string })[] = []
  let history: Row[] = []
  let usable: Role[] = []
  /** Why the last read failed; the ones from before then still count. */
  let failed: string | undefined = 'not read yet'
  let turn = 0
  /** The turn that `rows` are from. What began before it is older, and left aside. */
  let shown = 0

  const ask = (method: string, path: string, by?: string, body?: unknown) => fetchImpl(`${url}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(by ? { 'x-kguardian-user': by } : {}),
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    redirect: 'error',
    signal: AbortSignal.timeout(WAIT_MS),
  })

  function apply(all: Row[]): void {
    const next: Role[] = []
    rows = all.map(({ id, name, role: raw, changedBy, changedAt }) => {
      const row = { id, name, role: raw, changedBy, changedAt }
      try {
        const role = parse(raw)
        if (tooManyNamespaces([...fixed, ...next, role])) throw new Error('all roles together name too many namespaces')
        next.push(role)
        return row
      } catch (e) {
        // Such as a cluster that was removed since. It gives nobody anything.
        return { ...row, problem: text(e) }
      }
    })
    usable = next
  }

  async function read(): Promise<void> {
    const mine = ++turn
    try {
      const res = await ask('GET', '')
      if (!res.ok) {
        await res.body?.cancel()
        throw new Error(res.status === 404 ? 'this Broker is too old for roles made in the UI' : `the Broker answered ${res.status}`)
      }
      const got = (await res.json()) as { items?: unknown; history?: unknown }
      if (!Array.isArray(got?.items) || !got.items.every(isRow)) throw new Error('the Broker gave no usable answer')
      if (mine < shown) return
      shown = mine
      apply(got.items)
      history = Array.isArray(got.history) ? got.history.filter(isRow) : []
      failed = undefined
    } catch (e) {
      if (mine < shown) return
      if (failed !== text(e)) console.error(`Roles made in the UI could not be read, so ${usable.length ? 'those from before still count' : 'only those of the chart count'}: ${text(e)}`)
      failed = text(e)
    }
  }

  async function bodyOf(req: Req): Promise<unknown> {
    const parts: Buffer[] = []
    let size = 0
    for await (const p of req) {
      const b = Buffer.from(p as Uint8Array)
      size += b.length
      if (size > BODY_MAX) throw new Error('that is too long')
      parts.push(b)
    }
    return JSON.parse(Buffer.concat(parts).toString('utf8'))
  }

  async function answer(req: Req, who: Identity, say: Say): Promise<void> {
    const q = new URLSearchParams((req.url ?? '').split('?')[1] ?? '')
    if (req.method === 'GET') {
      await read()
      return say(200, { fixed, items: rows, history, can, problem: failed, people: sent?.() })
    }
    if (req.method !== 'PUT' && req.method !== 'DELETE') return say(405, 'GET, PUT or DELETE')
    if (!fromOwnPage(req.headers)) return say(403, 'only from the page itself')
    const name = q.get('name') ?? ''
    let res: Response
    try {
      if (req.method === 'PUT') {
        if (!String(req.headers['content-type']).startsWith('application/json')) return say(415, 'send JSON')
        let role: Role
        let was: unknown
        let raw: unknown
        try {
          const body = (await bodyOf(req)) as { role?: unknown; was?: unknown } | null
          raw = body?.role
          was = body?.was
          role = parse(raw)
          if (role.name !== name) throw new Error('the name differs from the one in the address')
          if (was !== undefined && !Number.isInteger(was)) throw new Error('was must be a number')
          await read()
          if (tooManyNamespaces([...fixed, ...usable.filter((r) => r.name !== name), role])) throw new Error('all roles together would name too many namespaces')
        } catch (e) {
          return say(400, text(e))
        }
        res = await ask('PUT', `/${encodeURIComponent(name)}`, header(who.user), { role: raw, was })
      } else {
        const was = q.get('was') ?? ''
        if (!/^\d+$/.test(was) || !name) return say(400, 'name and was are needed')
        res = await ask('DELETE', `/${encodeURIComponent(name)}?was=${was}`, header(who.user))
      }
    } catch {
      return say(502, 'The Broker gave no answer. The change may have been made all the same: look at the list.')
    }
    const said = await res.text().catch(() => '')
    if (!res.ok) {
      let message = `the Broker answered ${res.status}`
      try {
        const m = (JSON.parse(said) as { error?: { message?: unknown } }).error?.message
        if (typeof m === 'string') message = m
      } catch { /* not ours to pass on */ }
      return say(res.status === 409 || res.status === 400 ? res.status : 502, message)
    }
    // Here at once, even if the Broker goes away now, and not undone by a read
    // that began before. Another replica of this server follows in some seconds.
    let item: unknown
    try { item = (JSON.parse(said) as { item?: unknown }).item } catch { /* as below */ }
    if (!isRow(item)) return say(502, 'The Broker gave no usable answer. The change may have been made all the same: look at the list.')
    const row = item
    shown = ++turn
    apply([...rows.filter((r) => r.name !== row.name), ...(req.method === 'PUT' ? [row] : [])])
    await read()
    say(200, { ok: true })
  }

  void read()
  setInterval(() => void read(), READ_MS).unref()
  return { roles: () => usable, answer, read }
}

/** Names are any text, and a header is one byte per character (as in roles.ts). */
const header = (s: string): string =>
  // eslint-disable-next-line no-control-regex
  Buffer.from(s.replace(/[\u0000-\u001f\u007f]/g, ''), 'utf8').toString('latin1')
