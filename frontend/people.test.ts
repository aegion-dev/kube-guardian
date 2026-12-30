import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, expect, it, vi } from 'vitest'
import { people, scimRoute } from './people.ts'
import { roleGate, type Identity } from './roles.ts'

const closers: (() => unknown)[] = []
afterEach(async () => { vi.restoreAllMocks(); for (const c of closers.splice(0)) await c() })
const listen = async (h: http.RequestListener) => {
  const s = http.createServer(h)
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  closers.push(() => { s.closeAllConnections(); return new Promise((r) => s.close(r)) })
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`
}
const person = (userName: string, o = {}) => ({ userName, emails: [], active: true, groups: [0], ...o })
const id = (...names: string[]): Identity => ({ user: names[0], names, groups: ['from-session'] })
const answers = (body: unknown, status = 200) => vi.fn(async () => new Response(JSON.stringify(body), { status }))
const env = { SCIM: 'true', BROKER_SCIM_TOKEN: 'scim-tok' } as NodeJS.ProcessEnv

it('takes groups from the identity provider, and refuses who is not active any more', async () => {
  const p = people(env, answers({ version: 3, people: [
    person('ann@x.io'), person('bob@x.io', { active: false }), person('u-3', { emails: ['cy@x.io'] }),
    person('d1', { emails: ['shared@x.io'], groups: [0, 1] }), person('d2', { emails: ['shared@x.io'], groups: [1] }),
    person('e1', { emails: ['both@x.io'] }), person('e2', { emails: ['both@x.io'], active: false }),
    // Somebody else has the name of a former colleague now.
    person('again@x.io'),
  ], groups: [['ops'], ['b', 'id-b']], former: ['GONÉ@x.io', 'gone@x.io', 'again@x.io'] }) as never)
  const groups = async (...n: string[]) => (await p.known(id(...n)))?.groups
  expect(await groups('ann@x.io')).toEqual(['ops'])
  expect(await groups('bob@x.io')).toBeUndefined()
  expect(await groups('cy@x.io', 'opaque')).toEqual(['ops'])
  expect(await groups('shared@x.io')).toEqual(['b', 'id-b'])
  expect(await groups('both@x.io')).toBeUndefined()
  expect(await groups('gone@x.io')).toBeUndefined()
  expect(await groups('goné@x.io')).toBeUndefined()
  expect(await groups('again@x.io')).toEqual(['ops'])
  // Never sent: as without SCIM.
  expect(await groups('contractor@x.io')).toEqual(['from-session'])
})

it('lets nobody in before it knows, and keeps what it knows', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  await expect(people(env, answers({}, 503) as never).known(id('ann@x.io'))).rejects.toThrow('503')
  await expect(people(env, answers({ version: 1, people: [{ userName: 'x' }], groups: [['ops'], ['b', 'id-b']], former: [] }) as never).known(id('ann@x.io'))).rejects.toThrow('usable')
  vi.useFakeTimers()
  try {
    let down = false
    const f = vi.fn(async (u: string) => down ? new Response('', { status: 503 }) : new Response(JSON.stringify(u.includes('since=1') ? { version: 1, same: true } : { version: 1, people: [person('bob@x.io', { active: false })], groups: [['ops'], ['b', 'id-b']], former: [] })))
    const p = people(env, f as never)
    expect(await p.known(id('bob@x.io'))).toBeNull()
    await vi.advanceTimersByTimeAsync(15_000)
    expect(f.mock.calls[1][0]).toMatch(/since=1$/)
    down = true
    await vi.advanceTimersByTimeAsync(15_000)
    expect(await p.known(id('bob@x.io'))).toBeNull()
    expect(p.counts()).toMatchObject({ people: 1, active: 0, problem: 'the Broker answered 503' })
  } finally { vi.useRealTimers() }
})

it('decides over a session that goes on, also for a role for everyone', async () => {
  const broker = await listen((_q, r) => void r.setHeader('content-type', 'application/json').end(JSON.stringify({ version: 1, people: [person('ann@x.io'), person('bob@x.io', { active: false })], groups: [['ops'], ['b', 'id-b']], former: [] })))
  const roles = [{ name: 'Ops', groups: ['ops'] }, { name: 'All', everyone: true, clusters: ['lab'] }]
  const gate = roleGate({ ...env, ROLES: JSON.stringify(roles), VITE_API_URL: broker } as NodeJS.ProcessEnv, ['lab'], async (h) => id(`${h.cookie}@x.io`))
  const ui = await listen((q, r) => void gate(q as never, r as never, () => r.writeHead(299).end()))
  const get = async (path: string, cookie: string) => fetch(ui + path, { headers: { cookie } })
  expect((await get('/api/workloads', 'ann')).status).toBe(299)
  expect((await get('/clusters/lab/api/workloads', 'ann')).status).toBe(299)
  for (const p of ['/api/workloads', '/clusters/lab/api/workloads', '/clusters.json']) expect((await get(p, 'bob')).status, p).toBe(403)
  expect(await (await get('/access.json', 'bob')).json()).toMatchObject({ signedIn: true, roles: [], namespaces: {} })
})

it('the way in takes its own token and its own paths only', async () => {
  const seen: { method?: string; url?: string; auth?: string; user?: unknown; body: string }[] = []
  let status = 201
  const broker = await listen(async (q, r) => {
    let body = ''
    for await (const c of q) body += c
    seen.push({ method: q.method, url: q.url, auth: q.headers.authorization, user: q.headers['x-kguardian-user'], body })
    r.writeHead(status, { location: '/scim/v2/Users/1', 'content-type': 'application/json' }).end(status === 204 ? undefined : '{"id":"secret"}')
  })
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  const on = scimRoute({ ...env, VITE_API_URL: broker } as NodeJS.ProcessEnv)
  const ui = await listen((q, r) => void on(q as never, r as never, () => r.writeHead(299).end()))
  const call = (path: string, token = 'scim-tok', method = 'GET', body?: string) =>
    fetch(ui + path, { method, body, headers: { authorization: `Bearer ${token}`, 'x-kguardian-user': 'boss' } })
  for (const t of ['', 'nope', 'scim-tokk']) expect((await call('/scim/v2/Users', t)).status).toBe(401)
  for (const p of ['/scim/people', '/scim', '/scim/v2/', '/scim/v2/Users/a%2F..%2Fx', '/scim/v2/Me', '/scim/v2/Users/a/b', '/scim//v2/Users']) expect((await call(p)).status, p).toBe(404)
  expect((await call('/scim/v2/Users', 'scim-tok', 'OPTIONS')).status).toBe(405)
  expect((await call('/scim/v2/Users', 'scim-tok', 'POST', 'x'.repeat(8 * 1024 * 1024 + 1))).status).toBe(413)
  expect((await call('/scimitar')).status).toBe(299)
  expect(seen).toEqual([])

  const made = await call('/scim/v2/Users', 'scim-tok', 'POST', '{"userName":"ann"}')
  expect([made.status, made.headers.get('location')]).toEqual([201, '/scim/v2/Users/1'])
  expect(seen[0]).toEqual({ method: 'POST', url: '/scim/v2/Users', auth: 'Bearer scim-tok', user: undefined, body: '{"userName":"ann"}' })
  await call('/scim/v2/Users?filter=userName%20eq%20%22a%22')
  expect(seen[1].url).toBe('/scim/v2/Users?filter=userName%20eq%20%22a%22')
  status = 204
  expect((await call('/scim/v2/Users/1-a', 'scim-tok', 'DELETE')).status).toBe(204)
  status = 500
  const bad = await call('/scim/v2/Groups')
  expect(bad.status).toBe(502)
  expect(await bad.text()).not.toContain('secret')
})

it('is a 404 when off, and does not start without a usable token', async () => {
  const end = vi.fn()
  const res = { statusCode: 0, setHeader: vi.fn(), end }
  await scimRoute({})({ url: '/scim/v2/Users', headers: {} } as never, res, vi.fn())
  expect(res.statusCode).toBe(404)
  expect(() => scimRoute({ SCIM: 'true' })).toThrow('needs BROKER_SCIM_TOKEN')
  expect(() => scimRoute({ SCIM: 'true', BROKER_SCIM_TOKEN: 'a\nb' })).toThrow('not usable')
})
