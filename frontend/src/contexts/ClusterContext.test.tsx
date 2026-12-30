// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const LIST = [{ id: 'primary', name: 'Production' }, { id: 'staging', name: 'Staging' }];
const answer = (body: unknown, ok = true) => vi.stubGlobal('fetch', vi.fn(async () => ({ ok, json: async () => body })));

async function open(url: string) {
  window.history.replaceState(null, '', url);
  vi.resetModules();
  const { ClusterProvider } = await import('./ClusterContext');
  const { ClusterSwitcher } = await import('../components/ClusterSwitcher');
  const { ClusterGate } = await import('../components/ClusterGate');
  const { apiClient } = await import('../services/api');
  render(<ClusterProvider><ClusterGate><ClusterSwitcher /><p>app</p></ClusterGate></ClusterProvider>);
  return apiClient.baseURL;
}

beforeEach(() => answer(LIST));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, '', '/'); });

test('without a cluster in the address, the one the UI runs in, by its name', async () => {
  expect(await open('/#/risks')).toBe('/api');
  await screen.findByRole('button', { name: 'Cluster: Production' });
});

test('the address decides which Broker is read', async () => {
  expect(await open('/?cluster=staging#/risks')).toBe('/clusters/staging/api');
  await screen.findByRole('button', { name: 'Cluster: Staging' });
});

test('a cluster that is not set up is never shown as another one', async () => {
  expect(await open('/?cluster=gone')).toBe('/clusters/gone/api');
  await screen.findByRole('heading', { name: 'There is no cluster gone here' });
  expect(screen.queryByText('app')).toBeNull();
  expect(screen.getByRole('link', { name: 'Staging' }).getAttribute('href')).toBe('?cluster=staging');
});

test('an id that is a path never leads to the local cluster, not even without a list', async () => {
  answer(null, false);
  expect(await open('/?cluster=..')).toBe('/clusters/_/api');
  expect(screen.getByRole('heading', { name: 'There is no cluster .. here' })).toBeTruthy();
  expect(screen.queryByText('app')).toBeNull();
});

test('one cluster, or a server that knows no list: named, nothing to choose', async () => {
  for (const [body, ok] of [[[LIST[0]], true], [null, false], [{ x: 1 }, true]] as const) {
    answer(body, ok);
    await open('/');
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect((screen.getByRole('button') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('app')).toBeTruthy();
    cleanup();
  }
});

test('switching goes to the same view of the other cluster, without this one\'s namespace', async () => {
  await open('/#/workload?ns=payments&name=checkout');
  const assign = vi.fn();
  vi.stubGlobal('location', { ...window.location, hash: window.location.hash, pathname: '/', assign });
  fireEvent.click(await screen.findByRole('button', { name: 'Cluster: Production' }));
  fireEvent.click(screen.getByRole('button', { name: 'Staging' }));
  expect(assign).toHaveBeenCalledWith('?cluster=staging#/workloads');
});

test('someone whose role leaves out the local cluster lands on one they have, and only from the plain address', async () => {
  answer([LIST[1]]);
  await open('/#/risks');
  const replace = vi.fn();
  vi.stubGlobal('location', { ...window.location, search: '', hash: '#/risks', pathname: '/', replace });
  await waitFor(() => expect(replace).toHaveBeenCalledWith('?cluster=staging#/risks'));
  cleanup();
  vi.unstubAllGlobals();
  answer([LIST[1]]);
  await open('/?cluster=primary');
  await screen.findByRole('heading', { name: 'There is no cluster primary here' });
});
