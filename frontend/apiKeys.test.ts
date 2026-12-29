import { describe, expect, it, vi } from 'vitest'
import { apiKeysOn, noV1, v1Proxy } from './apiKeys.ts'

describe('API keys that are off', () => {
  it('have no /v1, instead of the page of the app', () => {
    expect(apiKeysOn({})).toBe(false)
    expect(v1Proxy({}, () => ({ allow: true }))).toEqual({})
    const go = (url: string, env = {}) => {
      const res = { statusCode: 200, setHeader: vi.fn(), end: vi.fn() }
      const next = vi.fn()
      noV1(env)({ url, headers: {} }, res, next)
      return next.mock.calls.length ? 'next' : res.statusCode
    }
    expect(go('/v1/workloads')).toBe(404)
    expect(go('/v1x')).toBe('next')
    expect(go('/')).toBe('next')
    expect(go('/v1/workloads', { API_KEYS: 'true' })).toBe('next')
    expect(go('/v1', { API_KEYS: 'true' })).toBe(404)
  })
})
