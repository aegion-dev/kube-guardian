// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { ResourcesView } from './ResourcesView';
import { resourcesYaml, sortResources } from '../utils/resources';
import type { ResourceItem, ResourceRecommendations } from '../types/resources';

afterEach(cleanup);

const MI = 1024 * 1024;
const item = (o: Partial<ResourceItem> = {}): ResourceItem => ({
  namespace: 'shop', kind: 'Deployment', name: 'web', container: 'app', measured: true, pods: 2, silentPods: 0, hours: 168,
  cpu: { request: 1000, limit: null, state: 'high', suggestedRequest: 95 }, cpuP95: 80, cpuPeak: 400, throttledRatio: 0, throttled: false,
  memory: { request: 256 * MI, limit: 512 * MI, state: 'ok', suggestedRequest: 232 * MI }, memoryPeak: 200 * MI, suggestedMemoryLimit: 512 * MI, oomKills: 0,
  ...o,
});
const killed = item({ name: 'db', oomKills: 2, memory: { request: 256 * MI, limit: 512 * MI, state: 'low', suggestedRequest: 640 * MI }, suggestedMemoryLimit: 640 * MI });
const fresh = item({
  name: 'new', hours: 3.5, cpu: { request: 1000, limit: null, state: 'unknown', suggestedRequest: null },
  memory: { request: null, limit: null, state: 'unknown', suggestedRequest: null }, suggestedMemoryLimit: null,
});
const silent = { ...fresh, name: 'silent', measured: false, pods: 0, silentPods: 1, hours: 160 };
const answer = (o: Partial<ResourceRecommendations> = {}): ResourceRecommendations => ({
  enabled: true, days: 7, computedAt: new Date().toISOString(), stale: false, failed: false, truncated: false, items: [fresh, item(), killed, silent],
  totals: { containers: 3, unknown: 1, cpuOverMillis: 3620, memoryOverBytes: 0, cpuUnderMillis: 0, memoryUnderBytes: 768 * MI }, ...o,
});
const show = (r: ResourceRecommendations | Error, onOpenWorkload = vi.fn()) => {
  const api = { getResourceRecommendations: vi.fn(() => (r instanceof Error ? Promise.reject(r) : Promise.resolve(r))) };
  render(<ResourcesView namespace="shop" allNamespaces={false} onOpenWorkload={onOpenWorkload} api={api} />);
  return api;
};

test('lists what can hurt first, and says what is not known', async () => {
  const open = vi.fn();
  const api = show(answer(), open);
  const table = await screen.findByRole('table', { name: 'Resource requests' });
  expect(api.getResourceRecommendations).toHaveBeenCalledWith({ namespace: 'shop' });
  const rows = within(table).getAllByRole('row').slice(1);
  expect(rows.map((r) => within(r).getAllByRole('button')[0].textContent)).toEqual(['db', 'web', 'new', 'silent']);
  expect(rows[0].textContent).toContain('Killed for want of memory in this time.');
  expect(rows[0].textContent).toContain('256 MiB → 640 MiB');
  expect(rows[1].textContent).toContain('1.00 cores → 95m');
  // What fits needs no other number.
  expect(rows[1].textContent).toContain('256 MiBfits');
  expect(rows[2].textContent).toContain('3 h of history; a suggestion needs 24 h.');
  expect(rows[0].textContent).toContain('limit 512 MiB → 640 MiB');
  expect(rows[3].textContent).toContain('One more pod is on a node that sends no measurements now.');
  expect(rows[3].textContent).toContain('no samples that kguardian can tie to it');
  expect(within(rows[2]).queryByRole('button', { name: /Copy/ })).toBeNull();
  expect(screen.getByText(/1 of them has too little history/)).toBeTruthy();
  fireEvent.click(within(rows[1]).getAllByRole('button')[0]);
  expect(open).toHaveBeenCalledWith('shop', 'Deployment', 'web');

  fireEvent.click(screen.getByRole('button', { name: /Too low/ }));
  expect(within(table).getAllByRole('row')).toHaveLength(2);
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'nothing' } });
  expect(screen.getByText('None.')).toBeTruthy();
});

test('no history, no pass yet, an old one and an error are not an empty list', async () => {
  show(answer({ enabled: false, computedAt: null, items: [] }));
  expect(await screen.findByText('No usage history')).toBeTruthy();
  cleanup();
  show(answer({ computedAt: null, items: [] }));
  expect(await screen.findByText('Not worked out yet')).toBeTruthy();
  cleanup();
  show(answer({ computedAt: null, items: [], failed: true }));
  expect(await screen.findByText(/tried and failed/)).toBeTruthy();
  cleanup();
  show(answer({ failed: true }));
  expect((await screen.findByRole('alert')).textContent).toContain('The last calculation failed');
  cleanup();
  show(answer({ stale: true }));
  expect((await screen.findByRole('alert')).textContent).toContain('These numbers are old');
  cleanup();
  show(new Error('no route'));
  expect(await screen.findByText(/no route/)).toBeTruthy();
});

test('the YAML is one that Kubernetes takes', () => {
  expect(resourcesYaml(item())).toBe('resources:\n  requests:\n    cpu: 95m\n    memory: 232Mi\n  limits:\n    memory: 512Mi\n');
  // A limit under the request would be refused; an odd one is kept to the byte.
  const odd = item({ cpu: { request: 10, limit: 50, state: 'low', suggestedRequest: 95 }, suggestedMemoryLimit: 500_000_001 });
  expect(resourcesYaml(odd)).toContain('  limits:\n    cpu: 95m\n    memory: 500000001\n');
  // No limit is added where there is none.
  const free = item({ memory: { request: null, limit: null, state: 'unset', suggestedRequest: 232 * MI }, suggestedMemoryLimit: null });
  expect(resourcesYaml(free)).toBe('resources:\n  requests:\n    cpu: 95m\n    memory: 232Mi\n');
  expect(resourcesYaml(fresh)).toBeNull();
});

test('one that its limit holds back is among the ones that are too low', async () => {
  show(answer({ items: [item({ throttled: true, throttledRatio: 0.38, cpu: { request: 1000, limit: 1000, state: 'throttled', suggestedRequest: 1000 } })] }));
  fireEvent.click(await screen.findByRole('button', { name: /Too low 1/ }));
  const row = within(screen.getByRole('table')).getAllByRole('row')[1];
  expect(row.textContent).toContain('1.00 coresheld back');
  expect(row.textContent).toContain('38% of periods');
});

test('of what is too high, the largest is first', () => {
  const big = item({ name: 'z', pods: 9 });
  expect(sortResources([item(), big]).map((i) => i.name)).toEqual(['z', 'web']);
});
