// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';

const calls = vi.hoisted(() => [] as unknown[][]);
vi.mock('./components/NetworkGraph', () => ({ default: () => <div data-testid="map" /> }));
vi.mock('./components/DataTable', () => ({ default: () => <div /> }));
vi.mock('./hooks/useSeccompProfiles', () => ({ useSeccompProfiles: () => ({ api: {}, profiles: [], loading: false, error: null, refresh: async () => {} }) }));
vi.mock('./hooks/usePodData', () => ({
  usePodData: (...a: unknown[]) => {
    calls.push(a);
    return { pods: [], compute: { findings: [], enabled: false, supported: false, history: new Map() }, allPodsLookup: [], services: [], servicesListing: [], failedReads: { traffic: 0, syscalls: 0 }, loading: false, error: null, refreshData: () => {} };
  },
}));
vi.mock('./hooks/useNamespaces', () => ({ useNamespaces: () => ({ namespaces: ['shop'], loading: false }) }));
vi.mock('./hooks/useClusterEnvironment', () => ({ useClusterEnvironment: () => ({ cni: 'unknown', cniVersion: null, hubble: 'unknown' }) }));
vi.mock('./services/api', () => ({ default: { getAuditVerdicts: async () => [] } }));
const access = vi.hoisted(() => ({ now: {} as Record<string, unknown> }));
vi.mock('./contexts/AccessContext', async (real) => ({ ...(await real<object>()), useAccess: () => access.now }));

import App from './App';
import { ThemeProvider } from './contexts/ThemeContext';
import { SettingsProvider } from './contexts/SettingsContext';
import { ClusterProvider } from './contexts/ClusterContext';
import { AuthProvider } from './contexts/AuthContext';

beforeEach(() => { localStorage.clear(); calls.length = 0; vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('offline')))); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, '', window.location.pathname); });

const show = (hash: string) => {
  window.history.replaceState(null, '', hash);
  render(<ThemeProvider><AuthProvider><SettingsProvider><ClusterProvider><App /></ClusterProvider></SettingsProvider></AuthProvider></ThemeProvider>);
};
const on = (namespaces: Record<string, string[]>) => { access.now = { state: 'on', clusters: ['primary'], assistant: false, namespaces }; };

test('someone with one namespace: it is the only one read, and no node is', async () => {
  on({ primary: ['shop'] });
  show('#/map');
  await waitFor(() => expect(calls.some((c) => c[0] === 'shop')).toBe(true));
  expect(calls.at(-1)![2]).toMatchObject({ computeNodes: false });
  expect(document.body.textContent).not.toContain('All namespaces');
});

test('someone with the whole cluster: as before', async () => {
  on({});
  show('#/map');
  await waitFor(() => expect(calls.length).toBeGreaterThan(0));
  expect(calls.at(-1)![2]).not.toHaveProperty('computeNodes');
});

test('a link to a namespace of someone else says so', async () => {
  on({ primary: ['shop'] });
  show('#/map?ns=pay');
  await waitFor(() => expect(screen.getByText(/is not in your role or has no monitored pods/)).not.toBeNull());
  expect(calls.every((c) => c[0] !== 'pay')).toBe(true);
});
