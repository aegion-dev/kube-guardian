import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, expect, it, vi } from 'vitest'
import { roleGate } from './roles.ts'

const closers: (() => unknown)[] = []
afterEach(async () => { for (const c of closers.splice(0)) await c() })
const listen = async (h: http.RequestListener) => {
  const s = http.createServer(h)
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  closers.push(() => { s.closeAllConnections(); return new Promise((r) => s.close(r)) })
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`
}

const CHART = [
  { name: 'Admins', groups: ['admin'], clusters: ['*'], editRoles: true },
  { name: 'Shop', groups: ['shop'], namespaces: ['shop'], followUps: true },
]
const people: Record<string, { user: string; names: string[]; groups: string[] }> = {
  admin: { user: 'ann@example.com', names: ['ann@example.com'], groups: ['admin'] },
  shop: { user: 'bob@example.com', names: ['bob@example.com'], groups: ['shop'] },
  new: { user: 'cy@example.com', names: ['cy@example.com'], groups: ['pay'] },
}
type Row = { id: number; name: string; role: unknown; changedBy: string; changedAt: string }

async function start(rows: Row[] = [], env: Record<string, string> = {}) {
  let down = false
  let downAfter = false
  const seen: { method?: string; url?: string; auth?: string; user?: unknown; body: string }[] = []
  const broker = await listen(async (req, res) => {
    res.setHeader('content-type', 'application/json')
    if (down) return void res.writeHead(503).end('secret words')
    let body = ''
    for await (const c of req) body += c
    if (req.method !== 'GET') seen.push({ method: req.method, url: req.url, auth: req.headers.authorization, user: req.headers['x-kguardian-user'], body })
    const name = decodeURIComponent(req.url!.split('?')[0].slice('/ui-roles/'.length))
    const at = rows.findIndex((r) => r.name === name)
    let item: Row | undefined
    if (req.method === 'PUT') {
      const { role, was } = JSON.parse(body)
      if (was !== rows[at]?.id) return void res.writeHead(409).end('{"error":{"code":"changed","message":"somebody else changed this role"}}')
      const row = { id: 10 + seen.length, name, role, changedBy: 'x', changedAt: '2026-12-30T00:00:00Z' }
      if (at < 0) rows.push(row)
      else rows[at] = row
      item = row
    } else if (req.method === 'DELETE') [item] = rows.splice(at, 1)
    if (item) {
      down = downAfter
      return void res.end(JSON.stringify({ item }))
    }
    res.end(JSON.stringify({ items: rows, history: rows }))
  })
  const e = { ROLES: JSON.stringify(CHART), BROKER_ROLES_TOKEN: 'roles-tok', BROKER_FOLLOWUPS_TOKEN: 'f', VITE_API_URL: broker, ...env } as NodeJS.ProcessEnv
  const gate = roleGate(e, ['staging'], async (h) => people[String(h.cookie)] ?? null)
  const ui = await listen((req, res) => void gate(req as never, res as never, () => res.writeHead(299).end('through')))
  const call = async (path: string, who: string, method = 'GET', body?: unknown, headers: Record<string, string> = {}) => {
    const r = await fetch(ui + path, { method, headers: { cookie: who, 'content-type': 'application/json', 'sec-fetch-site': 'same-origin', ...headers }, body: body ? JSON.stringify(body) : undefined })
    const text = await r.text()
    return { status: r.status, text, json: () => JSON.parse(text) }
  }
  return { call, seen, rows, setDown: (d: boolean) => { down = d }, setDownAfter: () => { downAfter = true } }
}
const pay = { name: 'Pay team', groups: ['pay'], namespaces: ['pay'] }
const put = (role: { name: string }, was?: number) => [`/roles.json?name=${encodeURIComponent(role.name)}`, 'admin', 'PUT', { role, was }] as const

it('a role made in the UI counts at once, and no longer once it is removed', async () => {
  const { call, seen } = await start()
  expect((await call('/api/workloads', 'new')).status).toBe(403)
  expect((await call(...put(pay))).status).toBe(200)
  expect(seen[0]).toMatchObject({ method: 'PUT', url: '/ui-roles/Pay%20team', auth: 'Bearer roles-tok', user: 'ann@example.com' })
  expect((await call('/access.json', 'new')).json()).toMatchObject({ roles: ['Pay team'], namespaces: { primary: ['pay'] }, editRoles: false })
  expect((await call('/api/workloads', 'new')).status).toBe(299)
  expect((await call('/clusters/staging/api/workloads', 'new')).status).toBe(403)
  const { items, fixed, can } = (await call('/roles.json', 'admin')).json()
  expect(items).toMatchObject([{ name: 'Pay team', role: pay }])
  expect(fixed.map((r: { name: string }) => r.name)).toEqual(['Admins', 'Shop'])
  expect(can).toEqual({ accessLog: false, apiKeys: false, followUps: true, approveExceptions: false })
  // One somebody else changed meanwhile.
  expect(await call(...put(pay, 1))).toMatchObject({ status: 409, text: 'somebody else changed this role' })
  expect((await call(`/roles.json?name=Pay%20team&was=${items[0].id}`, 'admin', 'DELETE')).status).toBe(200)
  expect((await call('/api/workloads', 'new')).status).toBe(403)
})

it('only someone whose role in the chart says so gets there, and only from the page', async () => {
  const { call, seen } = await start([{ id: 1, name: 'Sneaky', role: { name: 'Sneaky', groups: ['shop'], editRoles: true }, changedBy: '', changedAt: '' }])
  await call('/roles.json', 'admin')
  for (const who of ['shop', 'new']) {
    for (const m of ['GET', 'PUT', 'DELETE']) expect((await call('/roles.json?name=x&was=1', who, m, m === 'PUT' ? { role: pay } : undefined)).status, `${who} ${m}`).toBe(403)
  }
  expect((await call('/roles.json', 'nobody')).status).toBe(401)
  for (const site of ['cross-site', 'same-site', 'none']) expect((await call(...put(pay), { 'sec-fetch-site': site })).status, site).toBe(403)
  expect((await call(...put(pay), { 'content-type': 'text/plain' })).status).toBe(415)
  expect((await call('/roles.json', 'admin', 'POST')).status).toBe(405)
  expect((await call('/roles.jsonx', 'admin')).status).toBe(404)
  expect(seen).toEqual([])
})

it('refuses what is not a role, or more than there is to give', async () => {
  const { call, seen } = await start()
  for (const [role, why] of [
    [{ ...pay, editRoles: true }, 'only a role in the chart'], [{ ...pay, name: 'Admins' }, 'have a role with this name'],
    [{ ...pay, name: '..' }, 'only dots'], [{ ...pay, namespaces: [] }, 'empty'], [{ ...pay, namespaces: ['pay-*'] }, 'patterns'], [{ ...pay, clusters: ['prod'] }, 'no cluster "prod"'],
    [{ name: 'Pay team' }, 'for nobody'], [{ ...pay, cluster: ['staging'] }, 'unknown setting'], [{ name: 'A', groups: ['a'], accessLog: true }, 'not set up'],
    [{ ...pay, namespaces: Array.from({ length: 200 }, (_, i) => `n${i}`) }, 'too many namespaces'],
  ] as const) {
    const r = await call(...put(role as { name: string }))
    expect(r.status, why).toBe(400)
    expect(r.text).toContain(why)
  }
  expect((await call('/roles.json?name=Other', 'admin', 'PUT', { role: pay })).status).toBe(400)
  expect((await call('/roles.json?name=x', 'admin', 'PUT', { role: { ...pay, users: ['x'.repeat(70_000)] } })).status).toBe(400)
  expect(seen).toEqual([])
})

it('one that no longer fits gives nothing and says why, and the others still count', async () => {
  const { call } = await start([
    { id: 1, name: 'Old', role: { name: 'Old', groups: ['pay'], clusters: ['removed'] }, changedBy: '', changedAt: '' },
    { id: 2, name: 'Pay team', role: pay, changedBy: '', changedAt: '' },
  ])
  const { items } = (await call('/roles.json', 'admin')).json()
  expect(items.map((r: { problem?: string }) => r.problem)).toEqual(['there is no cluster "removed"', undefined])
  expect((await call('/access.json', 'new')).json().roles).toEqual(['Pay team'])
})

it('keeps what it knows while the Broker is away, and says so', async () => {
  const { call, setDown } = await start([{ id: 2, name: 'Pay team', role: pay, changedBy: '', changedAt: '' }])
  await call('/roles.json', 'admin')
  setDown(true)
  const err = vi.spyOn(console, 'error').mockImplementation(() => {})
  expect((await call('/roles.json', 'admin')).json().problem).toBe('the Broker answered 503')
  expect(err).toHaveBeenCalledTimes(1)
  err.mockRestore()
  expect((await call('/api/workloads', 'new')).status).toBe(299)
  const r = await call(...put({ ...pay, name: 'B' }))
  expect(r.status).toBe(502)
  expect(r.text).not.toContain('secret')
})

it('a removal counts even if the Broker goes away right after it', async () => {
  const { call, setDownAfter } = await start([{ id: 2, name: 'Pay team', role: pay, changedBy: '', changedAt: '' }])
  await call('/roles.json', 'admin')
  expect((await call('/api/workloads', 'new')).status).toBe(299)
  setDownAfter()
  const err = vi.spyOn(console, 'error').mockImplementation(() => {})
  expect((await call('/roles.json?name=Pay%20team&was=2', 'admin', 'DELETE')).status).toBe(200)
  expect((await call('/roles.json', 'admin')).json()).toMatchObject({ items: [], problem: 'the Broker answered 503' })
  err.mockRestore()
  expect((await call('/api/workloads', 'new')).status).toBe(403)
})

it('needs its token, and without editRoles asks for nothing', async () => {
  expect(() => roleGate({ ROLES: JSON.stringify(CHART), BROKER_FOLLOWUPS_TOKEN: 'f' }, [], async () => null)).toThrow(/BROKER_ROLES_TOKEN/)
  // One that is no token stops the start, without being named.
  const bad = () => roleGate({ ROLES: JSON.stringify(CHART), BROKER_FOLLOWUPS_TOKEN: 'f', BROKER_ROLES_TOKEN: 'sec\nret' }, [], async () => null)
  expect(bad).toThrow(/not usable/)
  expect(bad).not.toThrow(/ret$/)
  const { call } = await start([], { ROLES: JSON.stringify([{ name: 'Shop', groups: ['shop'] }]) })
  expect((await call('/roles.json', 'shop')).status).toBe(403)
})
