// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import { loadFleetCluster } from '../utils/fleet';
import { ClustersView } from './ClustersView';

vi.mock('../contexts/ClusterContext', () => {
  const clusters = [{ id: 'primary', name: 'Production' }, { id: 'staging', name: 'Staging' }];
  return { useCluster: () => ({ clusters }) };
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const w = (status: string, critical = 0, high = 0) => ({ computedAt: 'x', posture: { status }, findingCounts: { critical, high, medium: 0, low: 0, info: 0 } });
const summary = { failing: 2, unknown: 3, accepted: 0, passing: 5, notAssessed: 9 };
const good: Record<string, unknown> = {
  '/version': { chart: '1.30.0', broker: '1.21.0' },
  '/node/status': { staleAfterSecs: 1, nodes: [{ node: 'a', stale: false }, { node: 'b', stale: true }] },
  '/workloads': { items: [w('risk', 1, 2), w('ok'), { computedAt: null }], nextAfter: null },
  '/compliance': { workloads: { total: 3, evaluated: 3, truncated: false }, frameworks: [{ id: 'cis', name: 'CIS', summary }] },
};
const at = (base: string, answers: Record<string, unknown>) => async (url: string) => {
  const path = url.slice(base.length).split('?')[0];
  if (!(path in answers)) throw new Error('unexpected');
  return answers[path];
};

test('two clusters, one of them out of reach: said, not counted as nothing', async () => {
  const local = at('/api', good);
  const get = async (url: string) => {
    if (url.startsWith('/clusters/staging/api/')) throw new TypeError('fetch failed');
    return local(url);
  };
  render(<ClustersView get={get} />);
  const table = screen.getByRole('table', { name: 'Clusters' });
  await waitFor(() => expect(within(table).queryByText('Loading…')).toBeNull());
  const [prod, staging] = within(table).getAllByRole('row').slice(1).map((r) => r.textContent!);
  expect(prod).toBe('Production1.30.02 (1 not reporting)31 at risk0 warning1 unknown1 ok1+ critical2+ high');
  expect(staging).toBe(`Staging${'Not known: could not reach the Broker'.repeat(4)}`);
  const cis = within(screen.getByRole('table', { name: /Compliance/ })).getAllByRole('row')[1];
  expect(cis.textContent).toBe('CIS2 failing3 unknown5 passingNot known: could not reach the Broker');
  expect(within(cis).getByRole('link').getAttribute('href')).toBe('/#/compliance?tab=cis');
  expect(within(table).getByRole('link', { name: 'Staging' }).getAttribute('href')).toBe('?cluster=staging#/workloads');
});

test('every page is added up, and a list that never ends is a minimum', async () => {
  let page = 0;
  const paged = async (url: string) => {
    if (!url.includes('/workloads')) return at('/api', good)(url);
    expect(url).toContain(page === 0 ? 'limit=500' : `after=a%2F${page}`);
    page += 1;
    return { items: [w('warn', 0, 1)], nextAfter: page < 3 ? `a/${page}` : null };
  };
  const three = await loadFleetCluster('/api', paged);
  expect(three.workloads).toMatchObject({ ok: true, value: { total: 3, high: 3, complete: true } });
  const endless = await loadFleetCluster('/api', async (url) => (url.includes('/workloads') ? { items: [w('ok')], nextAfter: 'x' } : {}));
  expect(endless.workloads).toMatchObject({ ok: true, value: { total: 10, complete: false } });
});

test('an answer that is not one is not known, and hides no other part', async () => {
  const odd = await loadFleetCluster('/api', at('/api', { ...good, '/workloads': { items: [{ computedAt: 'x', posture: { status: 'ok' }, findingCounts: { critical: '9' } }], nextAfter: null }, '/version': {} }));
  expect(odd.workloads).toEqual({ ok: false, why: 'the answer could not be read' });
  expect(odd.version.ok).toBe(false);
  expect(odd.nodes.ok && odd.frameworks.ok).toBe(true);
  const unknown = await loadFleetCluster('/api', at('/api', { ...good, '/version': { chart: 'unknown', broker: '1.21.0' }, '/workloads': { items: [w('constructor')], nextAfter: null } }));
  expect(unknown.version).toEqual({ ok: true, value: 'Broker 1.21.0' });
  expect(unknown.workloads).toMatchObject({ ok: true, value: { posture: { unknown: 1, ok: 0 } } });
});

test('what a refusal means', async () => {
  for (const [status, why] of [[401, 'the Broker refused the token'], [404, 'this Broker is too old for it'], [502, 'could not reach the Broker'], [503, 'the Broker is busy']] as const) {
    vi.stubGlobal('fetch', async () => new Response('', { status }));
    expect((await loadFleetCluster('/api')).version).toEqual({ ok: false, why });
  }
});

test('a role with some namespaces: their workloads added up, and nothing asked of the cluster as a whole', async () => {
  const asked: string[] = [];
  const get = async (url: string) => {
    asked.push(url);
    return url.includes('/workloads') ? { items: [w('ok')], nextAfter: url.includes('shop') && !url.includes('after') ? 'x' : null } : at('/api', good)(url);
  };
  const c = await loadFleetCluster('/api', get, ['pay', 'shop']);
  expect(c.workloads).toMatchObject({ ok: true, value: { total: 3, complete: true } });
  const why = { ok: false, why: 'your role has only some namespaces' };
  expect(c).toMatchObject({ nodes: why, frameworks: why, version: { ok: true } });
  expect(asked.sort()).toEqual(['/api/version', '/api/workloads?limit=500&namespace=pay', '/api/workloads?limit=500&namespace=shop', '/api/workloads?limit=500&namespace=shop&after=x']);
  const many = Array.from({ length: 30 }, (_, i) => `n${i}`);
  expect((await loadFleetCluster('/api', async () => ({ items: [w('ok')], nextAfter: null }), many)).workloads).toMatchObject({ value: { total: 30, complete: true } });
});
