// @vitest-environment node
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import http from 'http'
import { connect, type AddressInfo } from 'net'
import { createServer, preview } from 'vite'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { accessFor, identities, identityFrom, namespacesIn, needOf, roleGate, rolesFromEnv } from './roles.ts'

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
    for (const namespaces of [null, [], [''], 'shop', ['shop-*'], ['*'], ['a,b'], ['Shop']]) {
      expect(() => parse([{ name: 'a', everyone: true, namespaces }]), JSON.stringify(namespaces)).toThrow(/namespace/)
    }
    expect(() => parse([{ name: 'a', everyone: true, namespaces: ['shop'], assistant: true }])).toThrow(/whole cluster/)
    expect(() => parse([{ name: 'a', everyone: true, namespaces: ['shop'], accessLog: true }])).toThrow(/whole cluster/)
    expect(() => parse([{ name: 'a', everyone: true, clusters: ['staging'], accessLog: true }])).toThrow(/does not include/)
    expect(() => parse([{ name: 'a', everyone: true, namespaces: ['shop'], apiKeys: true }])).toThrow(/whole cluster/)
    expect(() => parse([{ name: 'a', everyone: true, clusters: ['staging'], apiKeys: true }])).toThrow(/does not include/)
    expect(() => roleGate({ ...env([{ name: 'a', everyone: true, apiKeys: true }]), SSO_USERINFO_URL: 'http://p/u' }, [])).toThrow(/BROKER_APIKEYS_TOKEN/)
    expect(() => parse([{ name: 'a', everyone: true, clusters: ['staging'], followUps: true }])).toThrow(/does not include/)
    expect(() => roleGate({ ...env([{ name: 'a', everyone: true, followUps: true }]), SSO_USERINFO_URL: 'http://p/u' }, [])).toThrow(/BROKER_FOLLOWUPS_TOKEN/)
    expect(() => parse([{ name: 'a', everyone: true, clusters: ['staging'], approveExceptions: true }])).toThrow(/does not include/)
    expect(() => roleGate({ ...env([{ name: 'a', everyone: true, approveExceptions: true }]), SSO_USERINFO_URL: 'http://p/u' }, [])).toThrow(/BROKER_EXCEPTIONS_TOKEN/)
    expect(() => roleGate({ ...env([{ name: 'a', everyone: true, accessLog: true }]), SSO_USERINFO_URL: 'http://p/u' }, [])).toThrow(/BROKER_AUDIT_TOKEN/)
    const many = (from: number) => Array.from({ length: 150 }, (_, i) => `n${from + i}`)
    expect(() => parse([{ name: 'a', everyone: true, namespaces: many(0) }, { name: 'b', everyone: true, namespaces: many(100) }])).toThrow(/more than 200/)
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
    expect(accessFor(who({ groups: ['qa', 'dev'] }), roles)).toMatchObject({
      roles: ['qa', 'dev'], grants: [{ clusters: ['staging'] }, { clusters: ['primary'] }], assistant: false,
    })
    expect(accessFor(who({ names: ['kim@example.com'] }), roles).roles).toEqual(['qa'])
  })
  it('adds up namespaces for each cluster by itself', () => {
    const access = accessFor(who({}), parse([
      { name: 'a', everyone: true, clusters: ['primary', 'staging'], namespaces: ['shop'] },
      { name: 'b', everyone: true, namespaces: ['pay', 'shop'] },
      { name: 'c', everyone: true, clusters: ['staging'] },
    ])!)
    expect(namespacesIn(access, 'primary')).toEqual(['pay', 'shop'])
    // One role with all of them is all of them.
    expect(namespacesIn(access, 'staging')).toBeNull()
    // Not null, which would be everything.
    expect(namespacesIn(access, 'lab')).toEqual([])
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
  const seen: { path: string; method?: string; sent?: string[]; user?: string; cookie?: string; namespaces?: string; auth?: string; keyClusters?: string }[] = []
  const people: Record<string, unknown> = {
    'sess=audit': { user: '5', email: 'audit@example.com', groups: ['audit'] },
    'sess=ops': { user: '1', email: 'ops@example.com', groups: ['ops'] },
    'sess=qa': { user: '2', email: 'qä@example.com', groups: ['qa'] },
    'sess=team': { user: '4', email: 'team@example.com', groups: ['shop'] },
    'sess=triage': { user: '7', email: 'triage@example.com', groups: ['triage'] },
    'sess=pay': { user: '8', email: 'pay@example.com', groups: ['pay'] },
    'sess=risk': { user: '11', email: 'risk@example.com', groups: ['risk'] },
    'sess=shoprisk': { user: '12', email: 'shoprisk@example.com', groups: ['shoprisk'] },
    'sess=payrisk': { user: '13', email: 'payrisk@example.com', groups: ['pay', 'shoprisk'] },
    'sess=both': { user: '9', email: 'both@example.com', groups: ['pay', 'shop'] },
    'sess=wide': { user: '10', email: 'wide@example.com', groups: ['pay', 'ops'] },
    'sess=keys': { user: '6', email: 'keys@example.com', groups: ['keys'] },
    'sess=chief': { user: '6', email: 'chief@example.com', groups: ['keys', 'ops'] },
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
    seen.push({ path: req.url!, method: req.method, sent: Object.keys(req.headers).sort(), user: req.headers['x-kguardian-user'] as string | undefined, cookie: req.headers.cookie, auth: req.headers.authorization, namespaces: req.headers['x-kguardian-namespaces'] as string | undefined, keyClusters: req.headers['x-kguardian-key-clusters'] as string | undefined })
    const limit = req.headers['x-kguardian-namespaces']
    if (limit && !req.url!.includes('old')) res.setHeader('x-kguardian-namespaces-applied', req.url!.includes('other') ? 'other' : limit)
    if (req.url!.includes('missing')) res.statusCode = 404
    if (req.url!.includes('broken')) { res.statusCode = 503; res.setHeader('retry-after', '7') }
    req.resume()
    res.setHeader('content-type', 'application/json')
    res.setHeader('access-control-allow-origin', '*')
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
      BROKER_AUTH_TOKEN: 'read-tok', BROKER_AUDIT_TOKEN: 'audit-tok', BROKER_APIKEYS_TOKEN: 'keys-tok', BROKER_FOLLOWUPS_TOKEN: 'follow-tok', BROKER_EXCEPTIONS_TOKEN: 'except-tok', API_KEYS: 'true',
      CLUSTERS: JSON.stringify([{ id: 'staging', name: 'Staging', url: primary, allowHttp: true }]),
      ROLES: JSON.stringify([
        { name: 'Operators', groups: ['ops'], clusters: ['*'], assistant: true },
        { name: 'Auditors', groups: ['audit'], accessLog: true },
        { name: 'Key makers', groups: ['keys'], apiKeys: true },
        { name: 'Triage', groups: ['triage'], followUps: true },
        { name: 'Risk', groups: ['risk'], approveExceptions: true },
        { name: 'Shop risk', groups: ['shoprisk'], namespaces: ['shop'], approveExceptions: true },
        { name: 'Pay team', groups: ['pay'], clusters: ['primary', 'staging'], namespaces: ['pay'], followUps: true },
        { name: 'Testers', groups: ['qa'], clusters: ['staging'], assistant: true },
        { name: 'Shop', groups: ['shop'], clusters: ['primary', 'staging'], namespaces: ['shop', 'pay'] },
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
    new Promise<{ status: number; body: string; headers: http.IncomingHttpHeaders }>((resolve, reject) => {
      const u = new URL(base)
      const req = http.request({ host: u.hostname, port: u.port, path, method, headers: { ...(cookie ? { cookie } : {}), ...headers } }, (res) => {
        let body = ''
        res.on('data', (d) => { body += d })
        res.on('end', () => resolve({ status: res.statusCode!, body, headers: res.headers }))
      })
      req.on('error', reject)
      req.end()
    })
  const paths = ['/api/workloads', '/clusters/staging/api/workloads', '/llm-api/health']

  it('gives a role what it includes', async () => {
    for (const p of paths) expect((await get(p, 'sess=ops')).status, p).toBe(200)
    expect(seen.map((s) => s.user)).toEqual(['ops@example.com', 'ops@example.com', undefined])
    expect(JSON.parse((await get('/access.json', 'sess=ops')).body)).toEqual({ enabled: true, signedIn: true, user: 'ops@example.com', roles: ['Operators'], assistant: true, accessLog: false, apiKeys: false, editRoles: false, followUps: [], approveExceptions: [], namespaces: {} })
    expect(JSON.parse((await get('/clusters.json', 'sess=ops')).body).map((c: { id: string }) => c.id)).toEqual(['primary', 'staging'])
  })
  it('reads the access log with its own token, and only for a role that has it', async () => {
    expect(JSON.parse((await get('/access.json', 'sess=audit')).body)).toMatchObject({ roles: ['Auditors'], accessLog: true })
    expect((await get('/api/access-log?limit=5', 'sess=audit', { authorization: 'Bearer mine' })).status).toBe(200)
    expect(seen.pop()).toMatchObject({ path: '/access-log?limit=5', auth: 'Bearer audit-tok', user: 'audit@example.com' })
    // Everything else of theirs, and another way to write the path, has the ordinary one.
    for (const p of ['/api/compliance', '/api/access-log/', '/api//access-log', '/api/access-log/x', '/api/api/access-log', '/api/x?/access-log']) {
      const { status } = await get(p, 'sess=audit')
      if (status === 200) expect(seen.pop()?.auth, p).toBe('Bearer read-tok')
      else expect(seen, p).toEqual([])
    }
    // The Broker refuses the ordinary token there.
    for (const who of ['sess=ops', 'sess=team']) {
      await get('/api/access-log', who, { 'x-auth-request-groups': 'audit' })
      expect(seen.pop()?.auth, who).toBe('Bearer read-tok')
    }
    // Not the log of another cluster.
    expect((await get('/clusters/staging/api/access-log', 'sess=ops')).status).toBe(404)
    expect(JSON.stringify(seen)).not.toContain('audit-tok')
    seen.length = 0
    expect((await get('/api/access-log')).status).toBe(401)
    expect(seen).toEqual([])
    // vite calls no proxyReq hook for these. Each gets the token it would have had, never the caller's.
    for (const [who, token] of [['sess=ops', 'read-tok'], ['sess=audit', 'audit-tok']]) {
      await get('/api/access-log', who, { expect: '100-continue', authorization: 'Bearer mine' })
      expect(seen.pop()?.auth, who).toBe(`Bearer ${token}`)
    }
    seen.length = 0
  })
  it('manages API keys with their own token, only for a role that has them', async () => {
    const page = { 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' }
    expect(JSON.parse((await get('/access.json', 'sess=keys')).body)).toMatchObject({ roles: ['Key makers'], apiKeys: true })
    for (const [m, p] of [['GET', '/api-keys'], ['POST', '/api-keys'], ['DELETE', '/api-keys/12']]) {
      expect((await get(`/api${p}`, 'sess=keys', { ...page, authorization: 'Bearer mine' }, m)).status, `${m} ${p}`).toBe(200)
      expect(seen.pop()).toMatchObject({ method: m, path: p, auth: 'Bearer keys-tok', user: 'keys@example.com' })
    }
    // For which other clusters is the server's word, not the page's.
    await get('/api/api-keys', 'sess=keys', { ...page, 'x-kguardian-key-clusters': 'staging' }, 'POST')
    expect(seen.pop()?.keyClusters).toBe('')
    await get('/api/api-keys', 'sess=chief', page, 'POST')
    expect(seen.pop()?.keyClusters).toBe('staging')
    await get('/api/workloads', 'sess=ops', { 'x-kguardian-key-clusters': 'x' })
    expect(seen.pop()?.keyClusters).toBeUndefined()
    // Anything else they write stays here, and what they read has the ordinary token.
    for (const [m, p] of [['DELETE', '/api-keys'], ['POST', '/api-keys/12'], ['PUT', '/api-keys/12'], ['DELETE', '/api-keys/x'], ['POST', '/pod/spec'], ['POST', '//api-keys'], ['POST', '/api-keys/']]) {
      expect((await get(`/api${p}`, 'sess=keys', page, m)).status, `${m} ${p}`).toBeGreaterThanOrEqual(400)
    }
    expect(seen).toEqual([])
    await get('/api/workloads', 'sess=keys')
    expect(seen.pop()?.auth).toBe('Bearer read-tok')
    // Nobody else's do.
    for (const who of ['sess=ops', 'sess=audit', 'sess=team', 'sess=none', undefined]) {
      expect((await get('/api/api-keys', who, page, 'POST')).status, who).toBeGreaterThanOrEqual(401)
      expect((await get('/api/api-keys/12', who, page, 'DELETE')).status, who).toBeGreaterThanOrEqual(401)
    }
    expect(seen).toEqual([])
    await get('/api/api-keys', 'sess=ops')
    expect(JSON.stringify(seen)).not.toContain('keys-tok')
    seen.length = 0
    // Nor of another cluster.
    await get('/clusters/staging/api/api-keys', 'sess=ops')
    expect(JSON.stringify(seen)).not.toContain('keys-tok')
    await get('/api/api-keys', 'sess=keys', { expect: '100-continue' })
    expect(seen.pop()?.auth).toBe('Bearer keys-tok')
    seen.length = 0
  })
  it('asks for exceptions with one token and decides on them with another', async () => {
    const page = { 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' }
    const all = '/compliance/exceptions'
    const asks = [all, `${all}/7/comments`, `${all}/7/withdraw`]
    const decide = `${all}/7/decision`
    // Who has which right, and where. "payrisk" has each in another namespace.
    for (const [who, path, auth, limit] of [
      ...asks.flatMap((p) => [['triage', p, 'follow-tok', undefined], ['pay', p, 'follow-tok', 'pay'], ['payrisk', p, 'follow-tok', 'pay']] as const),
      ['risk', decide, 'except-tok', undefined], ['shoprisk', decide, 'except-tok', 'shop'], ['payrisk', decide, 'except-tok', 'shop'],
    ] as const) {
      expect((await get(`/api${path}`, `sess=${who}`, { ...page, authorization: 'Bearer mine', 'x-auth-request-email': 'eve@example.com' }, 'POST')).status, `${who} ${path}`).toBe(200)
      expect(seen.pop(), `${who} ${path}`).toMatchObject({ method: 'POST', path, auth: `Bearer ${auth}`, user: `${who}@example.com` })
      await get(`/api${path}`, `sess=${who}`, { ...page, 'x-kguardian-namespaces': 'all' }, 'POST')
      expect(seen.pop()?.namespaces, `${who} ${path}`).toBe(limit)
    }
    expect(JSON.parse((await get('/access.json', 'sess=payrisk')).body)).toMatchObject({ followUps: ['pay'], approveExceptions: ['shop'] })
    // Nobody else's, and no other way to write the path or method.
    for (const [who, m, p] of [
      ['triage', 'POST', decide], ['pay', 'POST', decide], ['ops', 'POST', decide], ['ops', 'POST', all], ['risk', 'POST', all], ['shoprisk', 'POST', `${all}/7/withdraw`],
      ['risk', 'PUT', decide], ['risk', 'POST', `${decide}/`], ['risk', 'POST', `/${decide}`], ['risk', 'POST', `${all}/x/decision`], ['risk', 'POST', `${all}/7/%64ecision`], ['risk', 'POST', `${all}/7/comments/../decision`],
    ]) {
      expect((await get(`/api${p}`, `sess=${who}`, page, m)).status, `${who} ${m} ${p}`).toBeGreaterThanOrEqual(400)
    }
    expect((await get(`/clusters/staging/api${decide}`, 'sess=risk', page, 'POST')).status).toBeGreaterThanOrEqual(400)
    expect(seen).toEqual([])
    await get(`/api${all}`, 'sess=payrisk')
    expect(seen.pop()).toMatchObject({ auth: 'Bearer read-tok', namespaces: 'pay,shop' })
    // Without the proxyReq hook it has the same token.
    await get(`/api${decide}`, 'sess=risk', { ...page, expect: '100-continue', authorization: 'Bearer mine' }, 'POST')
    for (const s of seen) expect(['Bearer except-tok']).toContain(s.auth)
    seen.length = 0
  })
  it('writes follow-ups only where the role that allows it reaches', async () => {
    const page = { 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' }
    const at = '/workloads/pay/Deployment/api/follow-ups'
    const writes = [['PUT', at], ['POST', `${at}/comments`], ['POST', `${at}/ticket`]]
    for (const [who, may, limit] of [['triage', true, undefined], ['pay', ['pay'], 'pay'], ['both', ['pay'], 'pay'], ['wide', ['pay'], 'pay']] as const) {
      expect(JSON.parse((await get('/access.json', `sess=${who}`)).body), who).toMatchObject({ followUps: may })
      for (const [m, p] of writes) {
        expect((await get(`/api${p}`, `sess=${who}`, { ...page, authorization: 'Bearer mine', 'x-kguardian-namespaces': 'all' }, m)).status, `${who} ${m} ${p}`).toBe(200)
        expect(seen.pop()).toMatchObject({ method: m, path: p, auth: 'Bearer follow-tok', user: `${who}@example.com` })
        expect((await get(`/api${p}`, `sess=${who}`, page, m)).status).toBe(200)
        expect(seen.pop()?.namespaces, `${who} ${m} ${p}`).toBe(limit)
      }
    }
    // Reading has the ordinary token, and everything the person sees.
    await get(`/api${at}`, 'sess=both')
    expect(seen.pop()).toMatchObject({ auth: 'Bearer read-tok', namespaces: 'pay,shop' })
    await get(`/api${at}`, 'sess=wide')
    expect(seen.pop()).toMatchObject({ auth: 'Bearer read-tok', namespaces: undefined })
    // Nothing near it, nobody else, no other cluster and no other site.
    for (const [m, p] of [['POST', at], ['DELETE', at], ['PUT', `${at}/`], ['PUT', `${at}/comments`], ['PUT', `${at}/ticket`], ['POST', `${at}/ticket/x`], ['PUT', '/workloads/pay/Deployment/../api/x/follow-ups'], ['PUT', '/workloads/%2e%2e/Deployment/api/follow-ups'], ['PUT', '/workloads/pay/Deployment/a%2fb/follow-ups'], ['PUT', '/workloads/pay/api/follow-ups'], ['PUT', '/follow-ups'], ['POST', '/pod/spec']]) {
      expect((await get(`/api${p}`, 'sess=pay', page, m)).status, `${m} ${p}`).toBeGreaterThanOrEqual(400)
    }
    for (const who of ['sess=ops', 'sess=keys', 'sess=team', 'sess=none', undefined]) {
      for (const [m, p] of writes) expect((await get(`/api${p}`, who, page, m)).status, `${who} ${p}`).toBeGreaterThanOrEqual(401)
    }
    for (const [m, p] of writes) expect((await get(`/clusters/staging/api${p}`, 'sess=pay', page, m)).status).toBeGreaterThanOrEqual(400)
    for (const h of [{ 'sec-fetch-site': 'cross-site' }, { origin: 'https://other.example.com' }]) {
      expect((await get(`/api${at}`, 'sess=pay', h as Record<string, string>, 'PUT')).status).toBe(403)
    }
    expect(seen).toEqual([])
  })
  it('makes no key for a page that is not its own', async () => {
    const host = new URL(base).host
    for (const h of [{ 'sec-fetch-site': 'same-site' }, { 'sec-fetch-site': 'cross-site' }, { origin: 'https://other.example.com' }, { origin: 'null' }, { origin: `http://${host}`, 'sec-fetch-site': 'same-site' }]) {
      expect((await get('/api/api-keys', 'sess=keys', h as Record<string, string>, 'POST')).status, JSON.stringify(h)).toBe(403)
    }
    expect(seen).toEqual([])
    expect((await get('/api/api-keys', 'sess=keys', { origin: `http://${host}` }, 'POST')).status).toBe(200)
  })
  it('lets an API key read under /v1 without a sign-in, and nothing else', async () => {
    const key = `Bearer kgk_${'0a'.repeat(32)}`
    const r = await get('/v1/workloads?namespace=shop', 'sess=ops', { authorization: key, 'x-kguardian-user': 'boss', 'x-kguardian-namespaces': 'x', 'x-kguardian-component': 'evaluator', 'x-auth-request-email': 'boss' })
    expect(r.status).toBe(200)
    expect(r.headers).toMatchObject({ 'cache-control': 'no-store' })
    expect(r.headers['access-control-allow-origin']).toBeUndefined()
    const got = seen.pop()!
    expect(got).toMatchObject({ path: '/workloads?namespace=shop', auth: key })
    expect(got.sent!.filter((h) => h.startsWith('x-') || h === 'cookie')).toEqual([])
    // Not kguardian's own tokens, and not a session.
    for (const a of ['Bearer read-tok', 'Bearer keys-tok', 'Bearer kgk_', `${key}0`, `Basic ${key.slice(7)}`, `${key}, Bearer read-tok`]) {
      expect((await get('/v1/workloads', 'sess=ops', { authorization: a })).status, a).toBe(401)
    }
    expect((await get('/v1/workloads', 'sess=ops')).status).toBe(401)
    for (const m of ['POST', 'PUT', 'DELETE', 'PATCH']) expect((await get('/v1/api-keys', undefined, { authorization: key }, m)).status, m).toBe(405)
    for (const p of ['/v1/../api/workloads', '/v1/%61pi-keys', '/v1/x/../y', '/v1/a%2fb']) expect((await get(p, undefined, { authorization: key })).status, p).toBeGreaterThanOrEqual(400)
    for (const p of ['/v1', '/v1?x=1']) expect((await get(p, undefined, { authorization: key })).status, p).toBe(404)
    expect(seen).toEqual([])
    // What the Broker answers to anyone is not for outside.
    for (const p of ['/v1/metrics', '/v1/health', '/v1/metrics?x=1', '/v1/metrics/']) expect((await get(p, undefined, { authorization: key })).status, p).toBe(404)
    expect((await get('/v1/metrics', undefined, { authorization: key.replace('Bearer kgk', 'BEARER KGK') })).status).toBe(401)
    expect((await get('/v1/workloads', undefined, { authorization: key }, 'HEAD')).status).toBe(405)
    expect(seen).toEqual([])
    const broken = await get('/v1/broken', undefined, { authorization: key })
    expect(broken).toMatchObject({ status: 503, headers: { 'retry-after': '7' } })
    expect(broken.body).not.toContain('data')
    seen.length = 0
    // A key opens /v1 only.
    expect((await get('/api/workloads', undefined, { authorization: key })).status).toBe(401)
    expect(seen).toEqual([])
  })
  it.runIf(kind === 'preview')('does not keep a connection that asks for another protocol', async () => {
    const u = new URL(base)
    const socket = connect(Number(u.port), u.hostname)
    const closed = new Promise((r) => { socket.on('close', r); socket.on('error', () => {}) })
    socket.write('GET /v1/workloads HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')
    await closed
    expect(seen).toEqual([])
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
  it('tells each Broker which namespaces, whatever the browser says', async () => {
    const forged = { 'x-kguardian-namespaces': 'kube-system', 'X-KGUARDIAN-Namespaces': 'kube-system', connection: 'x-kguardian-namespaces' }
    for (const p of paths.slice(0, 2)) {
      expect(await get(p, 'sess=team', forged), p).toMatchObject({ status: 200, body: '{"data":1}' })
      expect((await get(p, 'sess=team', { ...forged, expect: '100-continue' })).status, p).toBe(200)
      expect((await get(p, 'sess=ops', forged)).status, p).toBe(200)
    }
    const limits = ['pay,shop', 'pay,shop', undefined]
    expect(seen.map((s) => s.namespaces)).toEqual([...limits, ...limits])
    expect((await get('/llm-api/health', 'sess=team')).status).toBe(403)
    expect(JSON.parse((await get('/access.json', 'sess=team')).body)).toMatchObject({ assistant: false, namespaces: { primary: ['pay', 'shop'], staging: ['pay', 'shop'] } })
  })
  it('holds back what a Broker did not limit', async () => {
    for (const p of paths.slice(0, 2)) {
      for (const how of ['old', 'other']) {
        const r = await get(`${p}?${how}`, 'sess=team')
        expect(r, p).toMatchObject({ status: 502 })
        expect(r.body).not.toContain('data')
        expect((await get(`${p}?${how}`, 'sess=ops')).status).toBe(200)
      }
      const missing = await get(`${p}?old,missing`, 'sess=team')
      expect([missing.status, missing.body]).toEqual([404, 'the Broker answered 404'])
      expect((await get(`${p}?missing`, 'sess=team')).body).toBe('{"data":1}')
    }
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
