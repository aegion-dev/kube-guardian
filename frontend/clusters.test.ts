import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import net, { type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { createServer } from 'vite'
import { clusterList, clustersFromEnv } from './clusters'
import { clusterProxies, clusterRoutes } from './vite.config'

const env = (list: unknown, more: Record<string, string> = {}) => ({ CLUSTERS: JSON.stringify(list), ...more }) as NodeJS.ProcessEnv
const one = { id: 'staging', name: 'Staging', url: 'https://b.example/kg/' }

describe('the cluster list', () => {
  it('is empty by default', () => {
    expect(clustersFromEnv({})).toEqual([])
    expect(clusterProxies({})).toEqual({})
    expect(clusterList([], {})).toEqual([{ id: 'primary', name: 'Primary' }])
  })

  it('gives each entry its own token, and tells the browser neither that nor the address', () => {
    const e = env([one, { id: 'lab', url: 'http://b.lab', allowHttp: true }], { CLUSTER_0_TOKEN: ' t0 ', CLUSTER_0_CA: 'PEM', CLUSTER_NAME: 'Production' })
    const got = clustersFromEnv(e)
    expect(got).toEqual([
      { id: 'staging', name: 'Staging', url: 'https://b.example/kg', token: 't0', ca: 'PEM' },
      { id: 'lab', name: 'lab', url: 'http://b.lab', token: undefined, ca: undefined },
    ])
    expect(clusterList(got, e)).toEqual([
      { id: 'primary', name: 'Production' }, { id: 'staging', name: 'Staging' }, { id: 'lab', name: 'lab' },
    ])
  })

  it.each([
    ['{', /not valid JSON/],
    ['{}', /must be a list/],
    [JSON.stringify([{ ...one, id: 'primary' }]), /is taken/],
    [JSON.stringify([one, one]), /entry 2: .*is taken/],
    [JSON.stringify([{ ...one, id: 'a/../b' }]), /id must be/],
    [JSON.stringify([{ ...one, url: 'http://b' }]), /unencrypted/],
    [JSON.stringify([{ ...one, url: 'file:///etc' }]), /https/],
    [JSON.stringify([{ ...one, url: 'https://u:p@b' }]), /host and a path/],
    [JSON.stringify([{ ...one, url: 'nonsense' }]), /not a URL/],
  ])('refuses %s', (CLUSTERS, why) => {
    expect(() => clustersFromEnv({ CLUSTERS } as NodeJS.ProcessEnv)).toThrow(why)
  })

  it('does not print a token it refuses', () => {
    const e = env([one], { CLUSTER_0_TOKEN: 'two words' })
    expect(() => clustersFromEnv(e)).toThrow(/^CLUSTERS entry 1: its token is not usable as a bearer token$/)
  })
})

async function ui(e: NodeJS.ProcessEnv) {
  const server = await createServer({
    configFile: false, logLevel: 'silent',
    plugins: [{ name: 'clusters', configureServer: (s) => void s.middlewares.use(clusterRoutes(e)) }],
    server: { port: 0, strictPort: false, proxy: clusterProxies(e) },
  })
  await server.listen()
  return { server, at: (p: string) => new URL(p, server.resolvedUrls!.local[0]) }
}
const listen = async (s: net.Server) => {
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  return (s.address() as AddressInfo).port
}

it('outlives a Broker that answers nonsense', async () => {
  let answer = ''
  const s = net.createServer((c) => {
    c.on('error', () => {})
    c.once('data', () => c.end(answer))
  })
  const { server, at } = await ui(env([{ id: 'a', url: `http://127.0.0.1:${await listen(s)}`, allowHttp: true }]))
  try {
    const rest = '\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}'
    for (const [line, status] of [
      ['HTTP/1.1 099 X', 502], ['HTTP/1.1 999 X', 502], ['HTTP/1.1 200 O\x01K', 200], ['HTTP/1.1 200 \xff\xfe', 200],
      ['HTTP/1.1 101 X\r\nUpgrade: x\r\nConnection: Upgrade', 502], ['nonsense', 502],
    ] as const) {
      answer = line + rest
      const got = await fetch(at('/clusters/a/api/version'))
      expect(got.status, line).toBe(status)
    }
    answer = `HTTP/1.1 200 OK${rest}`
    expect(await (await fetch(at('/clusters/a/api/version'))).json()).toEqual({})
  } finally {
    await server.close()
    s.close()
  }
})

it('reads a Broker with a private CA, and only with that CA and name', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kg-ca-'))
  const cert = (n: string, san: string) => {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
      '-subj', `/CN=${n}`, '-addext', `subjectAltName=${san}`, '-keyout', join(dir, `${n}.key`), '-out', join(dir, `${n}.crt`)], { stdio: 'ignore' })
    return { key: readFileSync(join(dir, `${n}.key`), 'utf8'), cert: readFileSync(join(dir, `${n}.crt`), 'utf8') }
  }
  const [right, wrongName] = [cert('right', 'IP:127.0.0.1'), cert('other', 'DNS:elsewhere.example')]
  const asked: string[] = []
  const brokers = [right, wrongName].map((c) => https.createServer(c, (req, res) => {
    asked.push(String(req.headers.authorization))
    res.setHeader('Content-Type', 'application/json').end('{}')
  }))
  const [good, misnamed] = await Promise.all(brokers.map(async (s) => `https://127.0.0.1:${await listen(s)}`))
  const { server, at } = await ui(env(
    [{ id: 'good', url: good }, { id: 'no-ca', url: good }, { id: 'wrong-ca', url: good }, { id: 'wrong-name', url: misnamed }],
    { CLUSTER_0_CA: right.cert, CLUSTER_0_TOKEN: 't', CLUSTER_1_TOKEN: 't', CLUSTER_2_CA: wrongName.cert, CLUSTER_2_TOKEN: 't', CLUSTER_3_CA: wrongName.cert, CLUSTER_3_TOKEN: 't' },
  ))
  try {
    expect((await fetch(at('/clusters/good/api/version'))).status).toBe(200)
    for (const id of ['no-ca', 'wrong-ca', 'wrong-name']) {
      expect((await fetch(at(`/clusters/${id}/api/version`))).ok, id).toBe(false)
    }
    expect(asked).toEqual(['Bearer t'])
  } finally {
    await server.close()
    for (const s of brokers) s.close()
    rmSync(dir, { recursive: true })
  }
})

// A real vite server in front of two stand-in Brokers.
it('keeps the clusters and the browser session apart on the wire', async () => {
  const seen: { at: string; url?: string; headers: http.IncomingHttpHeaders }[] = []
  const broker = async (at: string) => {
    const s = http.createServer((req, res) => {
      seen.push({ at, url: req.url, headers: req.headers })
      req.resume()
      const js = req.url === '/kg/evil.js'
      if (req.url === '/kg/away') return void res.writeHead(302, { Location: 'https://evil.example' }).end()
      res.writeHead(200, {
        'Content-Type': js ? 'text/javascript' : 'application/json; charset=utf-8',
        'Set-Cookie': 'session=stolen', 'Access-Control-Allow-Origin': '*', 'X-Kguardian-Export-Mode': 'full',
      })
      res.end(js ? 'alert(1)' : JSON.stringify({ at }))
    })
    return { s, url: `http://127.0.0.1:${await listen(s)}/kg` }
  }
  const [a, b] = [await broker('a'), await broker('b')]
  const e = env(
    [{ id: 'a', url: a.url, allowHttp: true }, { id: 'a-b', url: b.url, allowHttp: true }],
    { CLUSTER_0_TOKEN: 'token-a', CLUSTER_1_TOKEN: 'token-b', SSO_USER_HEADER: 'x-auth-request-email' },
  )
  const { server, at } = await ui(e)
  try {
    const headers = {
      Authorization: 'Bearer id-token', Cookie: 'sso=secret', 'X-Auth-Request-Email': 'ann@example.com',
      'X-Auth-Request-Access-Token': 'secret', 'X-Kguardian-User': 'someone-else',
    }
    const got = await fetch(at('/clusters/a-b/api/workloads?limit=1'), { headers })
    expect(await got.json()).toEqual({ at: 'b' })
    expect(got.headers.get('x-kguardian-export-mode')).toBe('full')
    for (const h of ['set-cookie', 'access-control-allow-origin']) expect(got.headers.get(h)).toBeNull()
    expect(seen).toHaveLength(1)
    expect(seen[0]).toMatchObject({ at: 'b', url: '/kg/workloads?limit=1' })
    expect(seen[0].headers).toMatchObject({ authorization: 'Bearer token-b', 'x-kguardian-user': 'ann@example.com' })
    expect(JSON.stringify(seen[0].headers)).not.toMatch(/secret|id-token|someone-else/)

    expect(await (await fetch(at('/clusters/a/api/pod/info'))).json()).toEqual({ at: 'a' })
    expect(seen[1].headers.authorization).toBe('Bearer token-a')

    const js = await fetch(at('/clusters/a/api/evil.js'))
    expect(js.headers.get('content-type')).toBe('application/octet-stream')
    expect(js.headers.get('x-content-type-options')).toBe('nosniff')
    expect(js.headers.get('content-security-policy')).toMatch(/sandbox/)
    const away = await fetch(at('/clusters/a/api/away'), { redirect: 'manual' })
    expect(away.headers.get('location')).toBeNull()

    seen.length = 0
    const refused: [string, string, number][] = [
      ['POST', '/clusters/a/api/pod/traffic', 405], ['DELETE', '/clusters/a/api/pod/info', 405],
      ['GET', '/clusters/a/api/pod%2f..%2fadmin', 400], ['GET', '/clusters/nope/api/pod/info', 404],
      ['GET', '/clusters/nope/', 404],
    ]
    for (const [method, path, status] of refused) expect((await fetch(at(path), { method })).status, path).toBe(status)
    expect(seen).toEqual([])
    expect(await (await fetch(at('/clusters.json'))).json()).toEqual(clusterList(clustersFromEnv(e), e))
  } finally {
    await server.close()
    await Promise.all([a, b].map(({ s }) => new Promise((r) => s.close(r))))
  }
})
