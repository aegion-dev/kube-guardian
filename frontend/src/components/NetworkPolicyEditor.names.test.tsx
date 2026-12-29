// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { PodInfo, PodNodeData } from '../types';
import { UNKNOWN_CLUSTER_ENVIRONMENT } from '../types';

const profile = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../services/profileApi', () => ({ profileApi: { getProfile: profile.get } }));
vi.mock('../services/api', () => {
  const apiClient = {
    getServiceByIP: vi.fn().mockResolvedValue(null),
    getPodDetailsByIP: vi.fn().mockResolvedValue(null),
    getPodDetailsByName: vi.fn().mockResolvedValue(null),
    getClusterEnvironment: vi.fn(async () => UNKNOWN_CLUSTER_ENVIRONMENT),
  };
  return { apiClient, default: apiClient };
});
vi.mock('../services/seccompApi', () => ({
  seccompApi: new Proxy({}, { get: () => vi.fn().mockResolvedValue(null) }),
}));

import NetworkPolicyEditor from './NetworkPolicyEditor';

const web = {
  pod_name: 'web-1', pod_ip: '10.0.0.1', pod_namespace: 'shop', time_stamp: '2026-12-29T00:00:00', node_name: 'worker-0', is_dead: false,
  workload_kind: 'Deployment', workload_name: 'web', workload_selector_labels: { app: 'web' }, pod_obj: { metadata: { labels: { app: 'web' } } },
} as unknown as PodInfo;
const out = (ip: string, port: string, ip_protocol = 'TCP') => ({ traffic_type: 'EGRESS', traffic_in_out_ip: ip, traffic_in_out_port: port, ip_protocol });
const node = (...traffic: unknown[]) => ({ id: 'web', label: 'web', pod: web, pods: [web], traffic, isExpanded: false }) as PodNodeData;
const open = async (pod: PodNodeData) => {
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={pod} />);
  fireEvent.click(await screen.findByRole('radio', { name: /CiliumNetworkPolicy/ }));
  await screen.findByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes('CiliumNetworkPolicy'));
  fireEvent.click(screen.getByText('Visual Editor'));
};
const knows = (names: string[]) =>
  profile.get.mockResolvedValue({ dimensions: { network: { peers: [{ peer: { ip: '203.0.113.7' }, names, namesTotal: names.length }] } } });

afterEach(cleanup);

test('names take the place of addresses when asked to', async () => {
  knows(['api.example.com']);
  await open(node(out('203.0.113.7', '443'), out('192.0.2.53', '53', 'UDP')));
  fireEvent.click(await screen.findByRole('checkbox', { name: '192.0.2.53/32' }));
  const use = await screen.findByRole('button', { name: 'Use names instead' });
  expect(use.hasAttribute('disabled')).toBe(true);
  fireEvent.click(screen.getByRole('checkbox', { name: /^api/ }));
  fireEvent.click(use);
  expect(profile.get).toHaveBeenCalledWith('shop', 'Deployment', 'web');
  expect(screen.getAllByLabelText('DNS name').map((e) => (e as HTMLInputElement).value)).toEqual(['api.example.com']);
  expect(screen.queryByDisplayValue('203.0.113.7/32')).toBeNull();
  expect(screen.getByDisplayValue('192.0.2.53/32')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Use names instead' })).toBeNull();
  expect(screen.getByText(/Restart the pods/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText('DNS name'), { target: { value: '*.example.com' } });
  expect(screen.getByLabelText('DNS name').getAttribute('aria-invalid')).toBe('true');
});

test('only the picked one of several names is used', async () => {
  knows(['api.example.com', 'other.example.net']);
  await open(node(out('203.0.113.7', '443'), out('192.0.2.53', '53', 'UDP')));
  fireEvent.click(await screen.findByRole('checkbox', { name: '192.0.2.53/32' }));
  const use = await screen.findByRole('button', { name: 'Use names instead' });
  expect(use.hasAttribute('disabled')).toBe(true);
  fireEvent.click(screen.getByRole('checkbox', { name: /^api\.example\.com/ }));
  fireEvent.click(use);
  expect(screen.getAllByLabelText('DNS name').map((e) => (e as HTMLInputElement).value)).toEqual(['api.example.com']);
});

test('without a rule for DNS it says why names are of no use', async () => {
  knows(['api.example.com']);
  await open(node(out('203.0.113.7', '443')));
  expect(await screen.findByText(/needs an egress rule for a DNS server you trust/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Use names instead' })).toBeNull();
});

test('nothing is offered where no names are known', async () => {
  profile.get.mockRejectedValue(new Error('no such workload'));
  await open(node(out('203.0.113.7', '443'), out('192.0.2.53', '53', 'UDP')));
  expect(await screen.findByDisplayValue('203.0.113.7/32')).toBeTruthy();
  expect(screen.queryByText('DNS names')).toBeNull();
});

test('a name typed by hand without a rule for DNS is warned about', async () => {
  profile.get.mockRejectedValue(new Error('no such workload'));
  await open(node(out('203.0.113.7', '443')));
  fireEvent.click(await screen.findByRole('button', { name: 'Add Name' }));
  expect(screen.getByText(/No rule here is for a DNS server you trust/)).toBeTruthy();
});
