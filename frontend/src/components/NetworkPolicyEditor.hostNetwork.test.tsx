// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { PodInfo, PodNodeData } from '../types';
import { UNKNOWN_CLUSTER_ENVIRONMENT } from '../types';

// The Policy Builder must render the host-network shapes the generators emit
// without crashing or showing an empty pod-label editor: an ipBlock peer with
// its explanatory note (standard), a read-only entities chip (Cilium), and the
// leading WARNING block when the target itself is host-network.

// A record carries the labels its workload's selector matches, as the
// Broker's do: a stored selector the pod's labels do not contain is not used
// (utils/selectorLabels).
const podRecord = (p: Partial<PodInfo> & { pod_name: string; pod_ip: string }): PodInfo => ({
  pod_namespace: 'default', time_stamp: '2026-09-03T00:00:00', node_name: 'worker-0', is_dead: false,
  pod_obj: { metadata: { labels: p.workload_selector_labels ?? {} } }, ...p,
});
const getPodPolicy = vi.hoisted(() => vi.fn());
vi.mock('../services/api', () => {
  const apiClient = { getPodPolicy, getClusterEnvironment: vi.fn(async () => UNKNOWN_CLUSTER_ENVIRONMENT) };
  return { apiClient, default: apiClient };
});
vi.mock('../services/seccompApi', () => ({
  seccompApi: new Proxy({}, { get: () => vi.fn().mockResolvedValue(null) }),
}));

import { answers } from './podPolicy.fixture';
import NetworkPolicyEditor from './NetworkPolicyEditor';

const web = podRecord({ pod_name: 'web', pod_ip: '10.0.0.1', pod_namespace: 'prod', workload_selector_labels: { app: 'web' } });
const target = { id: 'web', label: 'web', pod: web, pods: [web], traffic: [], isExpanded: false } as PodNodeData;

const NOTE = 'host-network peer monitoring/node-exporter on node worker-1 — podSelector cannot match host traffic';
const CILIUM_NOTE = 'host-network peer monitoring/node-exporter on node worker-1 — endpointSelector cannot match host traffic';

/** A peer with the node's address: the Broker answers by policy type. */
const hostnetEgress = async (name: string, ns: string | undefined, type: 'kubernetes' | 'cilium') =>
  answers({
    egress: [type === 'cilium'
      ? { entities: ['host', 'remote-node'], ports: ['9100/TCP'], note: CILIUM_NOTE }
      : { cidr: '10.0.0.20/32', ports: ['9100/TCP'], note: NOTE }],
  })(name, ns, type);

afterEach(cleanup);

test('standard visual editor: host-network peer shows as an ipBlock with its note, no label editor', async () => {
  getPodPolicy.mockImplementation(hostnetEgress);
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={target} />);
  // YAML view first (the default) — the comment line is in the document.
  const pre = await screen.findByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes(`# ${NOTE}`));
  expect(pre.textContent).toContain('cidr: 10.0.0.20/32');

  fireEvent.click(screen.getByText('Visual Editor'));
  expect(await screen.findByText(NOTE)).toBeTruthy();
  const cidr = screen.getByDisplayValue('10.0.0.20/32') as HTMLInputElement;
  expect(cidr).toBeTruthy();
  // The scope names what the generator chose, not "outside the cluster"; nothing asks for pod labels.
  expect((screen.getByDisplayValue('Node IP (host-network peer)') as HTMLSelectElement).value).toBe('external');
  expect(screen.queryByText('External traffic outside the cluster')).toBeNull();
  expect(screen.queryByPlaceholderText(/label key/i)).toBeNull();
});

test('cilium visual editor: host-network peer renders read-only entities chips', async () => {
  getPodPolicy.mockImplementation(hostnetEgress);
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={target} />);
  fireEvent.click(await screen.findByRole('radio', { name: /CiliumNetworkPolicy/ }));
  const pre = await screen.findByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes('toEntities:'));
  expect(pre.textContent).toContain('- host\n    - remote-node');
  expect(pre.textContent).not.toContain('toEndpoints');

  fireEvent.click(screen.getByText('Visual Editor'));
  expect(await screen.findByText('To Entities')).toBeTruthy();
  expect(screen.getByText('host')).toBeTruthy();
  expect(screen.getByText('remote-node')).toBeTruthy();
  expect(screen.getByText(CILIUM_NOTE)).toBeTruthy();
});

test('cilium visual editor: cross-namespace peer shows a namespace chip beside its labels', async () => {
  getPodPolicy.mockImplementation(answers({ egress: [{ labels: { app: 'sonarr' }, namespace: 'downloads', ports: ['8989/TCP'] }] }));
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={target} />);
  fireEvent.click(await screen.findByRole('radio', { name: /CiliumNetworkPolicy/ }));
  const pre = await screen.findByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes('toEndpoints:'));
  // The writer quotes the key (it contains ':' and '.'); still the exact Cilium label.
  expect(pre.textContent).toContain('"k8s:io.kubernetes.pod.namespace": downloads');
  fireEvent.click(screen.getByText('Visual Editor'));
  expect(await screen.findByText('namespace: downloads')).toBeTruthy();
  expect(screen.getByText('app=sonarr')).toBeTruthy();
});

test('host-network target: WARNING banner shown in both YAML and visual views', async () => {
  getPodPolicy.mockImplementation(answers({
    header: [
      'WARNING: monitoring/node-exporter runs with hostNetwork: true. A podSelector cannot select',
      'host-network pods; this policy will have no effect. Use a CiliumClusterwideNetworkPolicy',
      'with a nodeSelector (host firewall) instead.',
    ],
    ingress: [{ labels: { app: 'prometheus' }, ports: ['9100/TCP'] }],
  }));
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={target} />);
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('WARNING: monitoring/node-exporter runs with hostNetwork: true.');
  expect(alert.textContent).toContain('CiliumClusterwideNetworkPolicy');
  fireEvent.click(screen.getByText('Visual Editor'));
  expect(screen.getByRole('alert').textContent).toContain('hostNetwork: true');
  // The body is still rendered — the target selector and the normal peer.
  expect(await screen.findByText(/prometheus/)).toBeTruthy();
});
