import http from 'node:http'
import type { AddressInfo } from 'node:net'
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
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
    return { s, url: `http://127.0.0.1:${(s.address() as AddressInfo).port}/kg` }
  }
  const [a, b] = [await broker('a'), await broker('b')]
  const e = env(
    [{ id: 'a', url: a.url, allowHttp: true }, { id: 'a-b', url: b.url, allowHttp: true }],
    { CLUSTER_0_TOKEN: 'token-a', CLUSTER_1_TOKEN: 'token-b', SSO_USER_HEADER: 'x-auth-request-email' },
  )
  const server = await createServer({
    configFile: false, logLevel: 'silent',
    plugins: [{ name: 'clusters', configureServer: (s) => void s.middlewares.use(clusterRoutes(e)) }],
    server: { port: 0, strictPort: false, proxy: clusterProxies(e) },
  })
  await server.listen()
  try {
    const at = (p: string) => new URL(p, server.resolvedUrls!.local[0])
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
