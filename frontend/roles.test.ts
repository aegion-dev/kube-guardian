// @vitest-environment node
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import http from 'http'
import type { AddressInfo } from 'net'
import { createServer, preview } from 'vite'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { accessFor, identities, identityFrom, needOf, rolesFromEnv } from './roles.ts'

const env = (roles: unknown) => ({ ROLES: JSON.stringify(roles) })
const parse = (roles: unknown) => rolesFromEnv(env(roles), ['staging', 'lab'])

describe('rolesFromEnv', () => {
  it('is off only when nothing is set', () => {
    expect(rolesFromEnv({}, [])).toBeNull()
    for (const ROLES of ['', '[]', '{}', 'null', 'nope']) expect(() => rolesFromEnv({ ROLES }, []), ROLES).toThrow(/ROLES/)
  })
  it('refuses what it would otherwise not apply', () => {
    expect(() => parse([{ groups: ['a'] }])).toThrow(/needs a name/)
    expect(() => parse([{ name: 'a' }])).toThrow(/for nobody/)
    expect(() => parse([{ name: 'a', groups: [] }])).toThrow(/for nobody/)
    expect(() => parse([{ name: 'a', groups: 'ops' }])).toThrow(/list of names/)
    expect(() => parse([{ name: 'a', groups: [''] }])).toThrow(/list of names/)
    expect(() => parse([{ name: 'a', everyone: 'false' }])).toThrow(/true or false/)
    expect(() => parse([{ name: 'a', everyone: true, clusters: ['prod'] }])).toThrow(/no cluster "prod"/)
    expect(() => parse([{ name: 'a', everyone: true, teams: ['x'] }])).toThrow(/unknown setting "teams"/)
    expect(() => parse([{ name: 'a', everyone: true }, { name: 'a', everyone: true }])).toThrow(/taken/)
  })
  it('gives the local cluster and no assistant unless told otherwise', () => {
    expect(parse([{ name: 'a', everyone: true }])).toMatchObject([{ clusters: ['primary'], assistant: false }])
  })
})

describe('accessFor', () => {
  const roles = parse([
    { name: 'ops', groups: ['ops'], clusters: ['*'], assistant: true },
    { name: 'qa', groups: ['qa'], users: ['Kim@Example.com'], clusters: ['staging'] },
    { name: 'dev', groups: ['dev'] },
  ])!
  const who = (over: object) => ({ user: 'x', names: [], groups: [], ...over })
  it('adds up the roles someone has', () => {
    expect(accessFor(who({ groups: ['qa', 'dev'] }), roles)).toEqual({ roles: ['qa', 'dev'], clusters: ['staging', 'primary'], assistant: false })
    expect(accessFor(who({ names: ['kim@example.com'] }), roles).roles).toEqual(['qa'])
  })
  it('compares groups exactly', () => {
    expect(accessFor(who({ groups: ['Ops', 'ops-team', '*'] }), roles).roles).toEqual([])
  })
  it('does not take the user name someone can pick for themselves', () => {
    expect(identityFrom({ user: 'sub-1', email: '', preferredUsername: 'kim@example.com' })?.names).toEqual(['sub-1'])
  })
  it('takes no identity from an answer without one', () => {
    for (const b of [{}, null, 'x', [], { groups: ['ops'] }, { user: '', email: '' }]) expect(identityFrom(b)).toBeNull()
  })
})

describe('needOf', () => {
  it('knows all that is proxied', () => {
    expect(needOf('/api/workloads')).toEqual({ kind: 'cluster', id: 'primary' })
    expect(needOf('/apix')).toEqual({ kind: 'cluster', id: 'primary' })
    expect(needOf('/clusters/staging/api/x')).toEqual({ kind: 'cluster', id: 'staging' })
    expect(needOf('/clusters/staging?x')).toEqual({ kind: 'cluster', id: 'staging' })
    expect(needOf('/llm-api/health')).toEqual({ kind: 'assistant' })
    expect(needOf('/clusters.json?x=1')).toEqual({ kind: 'role' })
    for (const u of ['/', '/index.html', '/assets/a.js']) expect(needOf(u)).toBeNull()
  })
})

describe('identities', () => {
  const answer = (status: number, body: unknown = {}) => vi.fn(async () => new Response(JSON.stringify(body), { status }))
  it('asks once for a while, and again after', async () => {
    let t = 0
    const f = answer(200, { email: 'a@b.c' })
    const who = identities('http://p/u', f, () => t)
    await Promise.all([who({ cookie: 'a=1' }), who({ cookie: 'a=1' })])
    expect(f).toHaveBeenCalledTimes(1)
    await who({ cookie: 'a=2' })
    expect(f).toHaveBeenCalledTimes(2)
    t = 30_001
    await who({ cookie: 'a=1' })
    expect(f).toHaveBeenCalledTimes(3)
  })
  it('does not ask about a request without a session, and sends nothing but the session', async () => {
    const f = answer(200, { email: 'a@b.c' })
    const who = identities('http://p/u', f)
    expect(await who({ 'x-auth-request-email': 'boss@b.c' })).toBeNull()
    expect(f).not.toHaveBeenCalled()
    await who({ cookie: 'a=1', 'x-auth-request-groups': 'ops' })
    expect(f).toHaveBeenCalledWith('http://p/u', expect.objectContaining({ headers: { accept: 'application/json', cookie: 'a=1' } }))
  })
  it('fails, and does not keep it, when there is no answer', async () => {
    const f = vi.fn().mockResolvedValueOnce(new Response('', { status: 502 })).mockRejectedValueOnce(new Error('down'))
      .mockResolvedValueOnce(new Response('<html>', { status: 200 })).mockResolvedValue(new Response('{"user":"u"}', { status: 200 }))
    const who = identities('http://p/u', f)
    for (let i = 0; i < 3; i++) await expect(who({ cookie: 'a=1' })).rejects.toThrow('http://p/u')
    expect(await who({ cookie: 'a=1' })).toMatchObject({ user: 'u' })
  })
  it('takes a refusal for nobody', async () => {
    expect(await identities('http://p/u', answer(401))({ cookie: 'a=1' })).toBeNull()
  })
})

/** The real server, with its real proxies, in both forms it runs in. */
describe.each(['preview', 'dev'] as const)('the UI server with roles (%s)', (kind) => {
  const seen: { path: string; user?: string; cookie?: string }[] = []
  const people: Record<string, unknown> = {
    'sess=ops': { user: '1', email: 'ops@example.com', groups: ['ops'] },
    'sess=qa': { user: '2', email: 'qä@example.com', groups: ['qa'] },
    'sess=none': { user: '3', email: 'none@example.com' },
  }
  let proxyDown = false
  let base = ''
  const closers: (() => Promise<unknown>)[] = []
  const saved = { ...process.env }

  const listen = async (h: http.RequestListener) => {
    const s = http.createServer(h)
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
    closers.push(() => new Promise((r) => { s.closeAllConnections(); s.close(r) }))
    return `http://127.0.0.1:${(s.address() as AddressInfo).port}`
  }
  const broker: http.RequestListener = (req, res) => {
    seen.push({ path: req.url!, user: req.headers['x-kguardian-user'] as string | undefined, cookie: req.headers.cookie })
    req.resume()
    res.setHeader('content-type', 'application/json')
    res.end('{"data":1}')
  }

  beforeAll(async () => {
    const primary = await listen(broker)
    const oauth = await listen((req, res) => {
      const p = people[req.headers.cookie ?? '']
      res.statusCode = proxyDown ? 500 : p ? 200 : 401
      res.end(JSON.stringify(p ?? 'Unauthorized'))
    })
    Object.assign(process.env, {
      VITE_API_URL: primary, VITE_LLM_BRIDGE_URL: primary, SSO_USERINFO_URL: `${oauth}/oauth2/userinfo`, SSO_USER_HEADER: 'x-auth-request-email',
      CLUSTERS: JSON.stringify([{ id: 'staging', name: 'Staging', url: primary, allowHttp: true }]),
      ROLES: JSON.stringify([
        { name: 'Operators', groups: ['ops'], clusters: ['*'], assistant: true },
        { name: 'Testers', groups: ['qa'], clusters: ['staging'], assistant: true },
      ]),
    })
    vi.resetModules()
    if (kind === 'preview') {
      const outDir = mkdtempSync(join(tmpdir(), 'kg-roles-'))
      writeFileSync(join(outDir, 'index.html'), '<title>kguardian</title>')
      const s = await preview({ configFile: './vite.config.ts', logLevel: 'silent', build: { outDir }, preview: { port: 0, strictPort: false, host: '127.0.0.1' } })
      closers.push(() => s.close())
      base = s.resolvedUrls!.local[0]
    } else {
      const s = await createServer({ configFile: './vite.config.ts', logLevel: 'silent', server: { port: 0, strictPort: false, host: '127.0.0.1' } })
      await s.listen()
      closers.push(() => s.close())
      base = s.resolvedUrls!.local[0]
    }
  }, 30_000)
  afterAll(async () => {
    process.env = saved
    for (const c of closers.reverse()) await c()
  })
  beforeEach(() => { seen.length = 0; proxyDown = false })

  const get = (path: string, cookie?: string, headers: Record<string, string> = {}, method = 'GET') =>
    new Promise<{ status: number; body: string }>((resolve, reject) => {
      const u = new URL(base)
      const req = http.request({ host: u.hostname, port: u.port, path, method, headers: { ...(cookie ? { cookie } : {}), ...headers } }, (res) => {
        let body = ''
        res.on('data', (d) => { body += d })
        res.on('end', () => resolve({ status: res.statusCode!, body }))
      })
      req.on('error', reject)
      req.end()
    })
  const paths = ['/api/workloads', '/clusters/staging/api/workloads', '/llm-api/health']

  it('gives a role what it includes', async () => {
    for (const p of paths) expect((await get(p, 'sess=ops')).status, p).toBe(200)
    expect(seen.map((s) => s.user)).toEqual(['ops@example.com', 'ops@example.com', undefined])
    expect(JSON.parse((await get('/access.json', 'sess=ops')).body)).toEqual({ enabled: true, signedIn: true, user: 'ops@example.com', roles: ['Operators'], assistant: true })
    expect(JSON.parse((await get('/clusters.json', 'sess=ops')).body).map((c: { id: string }) => c.id)).toEqual(['primary', 'staging'])
  })
  it('keeps the rest from it, and does not name it', async () => {
    expect((await get('/clusters/staging/api/workloads', 'sess=qa')).status).toBe(200)
    expect(Buffer.from(seen[0].user!, 'latin1').toString('utf8')).toBe('qä@example.com')
    seen.length = 0
    // The assistant reads the local cluster, which this role does not have.
    for (const p of ['/api/workloads', '/apix', '/api', '/llm-api/health']) expect((await get(p, 'sess=qa')).status, p).toBe(403)
    expect(JSON.parse((await get('/access.json', 'sess=qa')).body)).toMatchObject({ roles: ['Testers'], assistant: false })
    expect(JSON.parse((await get('/clusters.json', 'sess=qa')).body)).toEqual([{ id: 'staging', name: 'Staging' }])
    expect(seen).toEqual([])
  })
  it('gives nothing to someone without a role, or without a session, whatever headers they send', async () => {
    const forged = { 'x-auth-request-groups': 'ops', 'x-auth-request-email': 'ops@example.com', 'x-kguardian-user': 'ops@example.com', 'x-forwarded-groups': 'ops' }
    for (const p of [...paths, '/clusters.json']) {
      expect((await get(p, 'sess=none', forged)).status, p).toBe(403)
      expect((await get(p, 'sess=made-up', forged)).status, p).toBe(401)
      expect((await get(p, undefined, forged)).status, p).toBe(401)
      expect((await get(p, undefined, { ...forged, expect: '100-continue' }, 'POST')).status, p).toBe(401)
    }
    expect(JSON.parse((await get('/access.json', 'sess=none')).body)).toMatchObject({ signedIn: true, roles: [] })
    expect(JSON.parse((await get('/access.json')).body)).toMatchObject({ signedIn: false, roles: [] })
    expect(seen).toEqual([])
  })
  it('is not passed by another way of writing the path', async () => {
    for (const p of ['//api/workloads', '/./api/workloads', '/x/../api/workloads', '/%61pi/workloads', '/API/workloads', '/clusters/./staging/api/x', '/clusters/primary/../staging/api/x', 'http://127.0.0.1/api/workloads', '/clusters/', '/clusters/staging/api/../../../api/x']) {
      await get(p, 'sess=none')
      await get(p)
    }
    expect(seen).toEqual([])
  })
  it('refuses while it cannot ask who someone is', async () => {
    proxyDown = true
    vi.spyOn(console, 'error').mockImplementation(() => {})
    for (const p of [...paths, '/access.json']) expect((await get(p, 'sess=ops; new=1')).status, p).toBe(503)
    expect(seen).toEqual([])
  })
  it('still serves the app itself to everyone', async () => {
    expect((await get('/', undefined, { accept: 'text/html' })).status).toBe(200)
  })
})
