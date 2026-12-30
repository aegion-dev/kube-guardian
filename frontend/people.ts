/**
 * People and groups from the identity provider, by SCIM (broker/src/scim.rs).
 * Runs on the UI server only.
 *
 * `/scim/v2/…` is where the identity provider sends them. It has no session, so
 * this path is open without a sign-in and takes the `scim` token only; the
 * Broker checks it again.
 *
 * What it sent decides here, next to what oauth2-proxy says about a session: a
 * person it knows has the groups it says and no others, and one who was
 * deactivated or removed has none, however long their session still lasts.
 */
import { createHash, timingSafeEqual } from 'crypto'
import { Unavailable, type Identity } from './roles.ts'

type Env = NodeJS.ProcessEnv
interface Person { userName: string; emails: string[]; active: boolean; groups: number[] }
interface Req extends AsyncIterable<unknown> { method?: string; url?: string; headers: Record<string, string | string[] | undefined> }
interface Res { statusCode: number; setHeader(name: string, value: string): unknown; end(body?: string): unknown }

const READ_MS = 15_000
const WAIT_MS = 30_000
/** A group of all people fits; see scim.rs. */
const BODY_MAX = 8 * 1024 * 1024

export const scimOn = (env: Env = process.env): boolean => env.SCIM?.trim().toLowerCase() === 'true'

function tokenOf(env: Env): string {
  const token = env.BROKER_SCIM_TOKEN?.trim()
  if (!token) throw new Error('SCIM needs BROKER_SCIM_TOKEN')
  // As in vite.config.ts. fetch would name the token when it refuses it.
  if (!/^[\x21-\x7e]{1,1024}$/.test(token)) throw new Error('BROKER_SCIM_TOKEN is not usable as a bearer token: it must be printable ASCII with no spaces, at most 1024 characters')
  return token
}
const brokerOf = (env: Env) => (env.VITE_API_URL || 'http://localhost:9090').replace(/\/$/, '')

const isNames = (v: unknown): v is string[] => Array.isArray(v) && v.every((n) => typeof n === 'string')
function isPerson(v: unknown): v is Person {
  const p = (v ?? {}) as Partial<Person>
  return typeof p.userName === 'string' && isNames(p.emails) && typeof p.active === 'boolean' && Array.isArray(p.groups) && p.groups.every((g) => Number.isInteger(g))
}

export interface People {
  /** The person as the identity provider has them. null: they may see nothing. */
  known(id: Identity): Promise<Identity | null>
  counts(): { people: number; active: number; changedAt?: string; problem?: string }
}

export function people(env: Env, fetchImpl: typeof fetch = fetch): People {
  const token = tokenOf(env)
  let version: number | undefined
  let changedAt: string | undefined
  let all: Person[] = []
  /** Of each group its name and the provider's id for it. */
  let groups: string[][] = []
  let byName = new Map<string, Person>()
  let byEmail = new Map<string, Person[]>()
  let former = new Set<string>()
  let failed: string | undefined
  let reading: Promise<void> | undefined

  async function load(): Promise<void> {
    try {
      const res = await fetchImpl(`${brokerOf(env)}/scim/people${version === undefined ? '' : `?since=${version}`}`, {
        headers: { authorization: `Bearer ${token}` }, redirect: 'error', signal: AbortSignal.timeout(WAIT_MS),
      })
      if (!res.ok) {
        await res.body?.cancel()
        throw new Error(res.status === 404 ? 'this Broker is too old for SCIM' : `the Broker answered ${res.status}`)
      }
      const got = (await res.json()) as { version?: unknown; same?: unknown; changedAt?: unknown; people?: unknown; groups?: unknown; former?: unknown } | null
      if (!Number.isInteger(got?.version)) throw new Error('the Broker gave no usable answer')
      if (got!.same !== true || got!.version !== version) {
        const sent = got!.people
        if (!Array.isArray(sent) || !sent.every(isPerson) || !isNames(got!.former) || !Array.isArray(got!.groups) || !got!.groups.every(isNames)) throw new Error('the Broker gave no usable answer')
        // As roles.ts has the names of a session, so that both are compared alike.
        const low = (s: string) => s.toLowerCase()
        const list = sent.map((p) => ({ ...p, userName: low(p.userName), emails: p.emails.map(low) }))
        all = list
        groups = got!.groups
        byName = new Map(list.map((p) => [p.userName, p]))
        byEmail = new Map()
        for (const p of list) for (const e of p.emails) byEmail.set(e, [...(byEmail.get(e) ?? []), p])
        former = new Set(got!.former.map(low))
        version = got!.version as number
        changedAt = typeof got!.changedAt === 'string' ? got!.changedAt : undefined
      }
      failed = undefined
    } catch (e) {
      const why = e instanceof Error ? e.message : 'something unexpected'
      if (failed !== why) console.error(`The identity provider's people could not be read, ${version === undefined ? 'so nobody gets in' : 'so those from before still count'}: ${why}`)
      failed = why
    }
  }
  const read = () => (reading ??= load().finally(() => { reading = undefined }))

  void read()
  setInterval(() => void read(), READ_MS).unref()
  return {
    async known(id) {
      if (version === undefined) await read()
      // Who was deactivated is not known, which is never a yes.
      if (version === undefined) throw new Unavailable(`people from the identity provider: ${failed}`)
      let found = id.names.flatMap((n) => byName.get(n) ?? [])
      // Two people with one address: nobody can say who this is, so all have to be active.
      if (!found.length) found = id.names.flatMap((n) => byEmail.get(n) ?? [])
      if (!found.length) return id.names.some((n) => former.has(n)) ? null : id
      if (found.some((p) => !p.active)) return null
      const [first, ...rest] = found
      return { ...id, groups: first.groups.filter((g) => rest.every((p) => p.groups.includes(g))).flatMap((g) => groups[g] ?? []) }
    },
    counts: () => ({ people: all.length, active: all.filter((p) => p.active).length, changedAt, problem: failed }),
  }
}

const PATHS = /^\/scim\/v2\/(?:(?:Users|Groups)(?:\/[A-Za-z0-9-]{1,64})?|ServiceProviderConfig|ResourceTypes|Schemas)(?:\?[^#]*)?$/
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])

/** Takes what the identity provider sends to the Broker. */
export function scimRoute(env: Env = process.env, fetchImpl: typeof fetch = fetch) {
  const on = scimOn(env)
  const digest = (s: string) => createHash('sha256').update(s).digest()
  const token = on ? tokenOf(env) : ''
  const wanted = digest(token)
  let warned = 0
  return async (req: Req, res: Res, next: () => void): Promise<void> => {
    const url = req.url ?? ''
    if (!/^\/scim(?:[/?#]|$)/.test(url)) return next()
    const say = (status: number, detail: string) => {
      res.statusCode = status
      res.setHeader('Content-Type', 'application/scim+json')
      res.setHeader('Cache-Control', 'no-store')
      if (status === 401) res.setHeader('WWW-Authenticate', 'Bearer')
      res.end(JSON.stringify({ schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'], status: String(status), detail }))
    }
    if (!on) return say(404, 'SCIM is off')
    const sent = /^bearer +(\S+)$/i.exec(typeof req.headers.authorization === 'string' ? req.headers.authorization : '')?.[1]
    if (!sent || !timingSafeEqual(digest(sent), wanted)) {
      if (sent && Date.now() - warned > 60_000) {
        warned = Date.now()
        console.warn('SCIM: somebody sent a wrong token to /scim/v2.')
      }
      return say(401, 'the token is missing or wrong')
    }
    if (!PATHS.test(url)) return say(404, 'there is no such path')
    if (!METHODS.has(req.method ?? '')) return say(405, 'this method is not supported')
    let body: Buffer | undefined
    try {
      const parts: Buffer[] = []
      let size = 0
      for await (const p of req) {
        const b = Buffer.from(p as Uint8Array)
        size += b.length
        if (size > BODY_MAX) return say(413, 'that is too long')
        parts.push(b)
      }
      if (size) body = Buffer.concat(parts)
    } catch { return say(400, 'the request broke off') }
    try {
      const r = await fetchImpl(brokerOf(env) + url, {
        method: req.method,
        headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/scim+json' } : {}) },
        body: body && req.method !== 'GET' ? new Uint8Array(body) : undefined,
        redirect: 'error', signal: AbortSignal.timeout(WAIT_MS),
      })
      if (r.status >= 500) {
        await r.body?.cancel()
        // Its text can name things in the cluster. The identity provider tries again.
        return say(r.status === 503 ? 503 : 502, 'the Broker could not do this now')
      }
      const text = await r.text()
      res.statusCode = r.status
      res.setHeader('Cache-Control', 'no-store')
      if (text) res.setHeader('Content-Type', 'application/scim+json')
      const at = r.headers.get('location')
      if (at) res.setHeader('Location', at)
      res.end(text)
    } catch { say(502, 'the Broker gave no answer') }
  }
}
