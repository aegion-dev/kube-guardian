// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { PodInfo, PodNodeData } from '../types';
import { UNKNOWN_CLUSTER_ENVIRONMENT } from '../types';

// The editor is the UI's generation path, so it is where the selector notes
// (utils/selectorLabels) have to reach the user: in the YAML it exports, and
// as an alert when a note is a WARNING, whether it leads the policy or sits
// above a rule. A policy on a stored selector says in the YAML which pods it
// covers and which pods' traffic its rules were built from, and raises no
// alert.

const podRecord = (p: Partial<PodInfo> & { pod_name: string; pod_ip: string }): PodInfo => ({
  pod_namespace: 'shop', time_stamp: '2026-09-03T00:00:00', started_at: '2026-09-01T00:00:00', node_name: 'worker-0', is_dead: false, ...p,
});

const web = podRecord({
  pod_name: 'web-7d9f8b6c5-x2x4q', pod_ip: '10.0.1.10', workload_kind: 'Deployment', workload_name: 'web',
  workload_selector_labels: { app: 'web' },
  pod_obj: { metadata: { labels: { app: 'web', 'pod-template-hash': '7d9f8b6c5' } } },
});
// An Argo Rollouts pod: the controller stores no selector for it.
const checkout = podRecord({
  pod_name: 'checkout-6c9f5d7b8f-m4n7q', pod_ip: '10.0.1.16', workload_kind: 'ReplicaSet', workload_name: 'checkout-6c9f5d7b8f',
  workload_selector_labels: null,
  pod_obj: { metadata: { labels: { app: 'checkout', 'rollouts-pod-template-hash': '6c9f5d7b8f' } } },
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

const target = (pod: PodInfo): PodNodeData =>
  ({ id: pod.pod_name, label: pod.pod_name, pod, pods: [pod], traffic: [], isExpanded: false }) as PodNodeData;
const outside = { cidr: '203.0.113.10/32', ports: ['8080/TCP'] };

const yamlWith = (needle: string) =>
  screen.findByText((_, el) => el?.tagName === 'PRE' && !!el.textContent?.includes(needle));

const WORKLOAD_NOTE = '# This policy selects by the selector of workload Deployment/web and applies to every pod carrying those labels.';
const OWN_LABELS = 'WARNING: shop/checkout-6c9f5d7b8f-m4n7q has no usable workload selector, so this policy selects it by all of its own labels';
const PEER_WARNING = 'WARNING: peer shop/checkout-6c9f5d7b8f-m4n7q has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: rollouts-pod-template-hash; the rule then stops matching and this traffic is denied';

afterEach(cleanup);

test('a stored workload selector: what the Broker says about it leads the YAML, and nothing is raised as an alert', async () => {
  const second = podRecord({ ...web, pod_name: 'web-7d9f8b6c5-bbbbb', pod_ip: '10.0.1.11' });
  getPodPolicy.mockImplementation(answers({ header: [WORKLOAD_NOTE.slice(2)], egress: [outside] }));
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={{ ...target(web), pods: [web, second] }} />);
  const pre = await yamlWith(WORKLOAD_NOTE);
  expect(pre.textContent).toContain('    matchLabels:\n      app: web\n');
  expect(screen.queryByRole('alert')).toBeNull();
  // Every live pod of the node, so that the rules cover what each of them does.
  expect(getPodPolicy).toHaveBeenCalledWith(web.pod_name, 'shop', 'kubernetes', [web.pod_name, second.pod_name]);
});

test("a pod selected by its own labels: the WARNING is an alert and leads the YAML, with the labels untouched", async () => {
  getPodPolicy.mockImplementation(answers({
    header: [
      OWN_LABELS,
      'and stops matching when any of them changes. These change with every rollout, run or pod: rollouts-pod-template-hash.',
      'Edit the selector down to labels that are stable and select only this workload before applying.',
    ],
    labels: { app: 'checkout', 'rollouts-pod-template-hash': '6c9f5d7b8f' },
    egress: [outside],
  }));
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={target(checkout)} />);
  const pre = await yamlWith(`# ${OWN_LABELS}`);
  expect(pre.textContent).toContain('"rollouts-pod-template-hash": 6c9f5d7b8f');
  const alert = screen.getByRole('alert');
  expect(alert.textContent).toContain(OWN_LABELS);
  expect(alert.textContent).toContain('These change with every rollout, run or pod: rollouts-pod-template-hash.');

  // The Cilium tab generates through its own hook.
  fireEvent.click(await screen.findByRole('radio', { name: /CiliumNetworkPolicy/ }));
  await yamlWith('endpointSelector:');
  expect((await yamlWith(`# ${OWN_LABELS}`)).textContent).toContain('kind: CiliumNetworkPolicy');
  expect(screen.getByRole('alert').textContent).toContain(OWN_LABELS);
});

test('a peer selected by labels known to change: the WARNING sits above the rule and is raised as an alert', async () => {
  getPodPolicy.mockImplementation(answers({
    header: [WORKLOAD_NOTE.slice(2)],
    egress: [{ labels: { app: 'checkout', 'rollouts-pod-template-hash': '6c9f5d7b8f' }, ports: ['8080/TCP'], note: PEER_WARNING }],
  }));
  // The target's own block does not warn here; the alert is the peer's.
  render(<NetworkPolicyEditor isOpen onClose={() => {}} pod={target(web)} />);
  const pre = await yamlWith(`  # ${PEER_WARNING}\n  - to:`);
  expect(pre.textContent).toContain('"rollouts-pod-template-hash": 6c9f5d7b8f');
  const alert = screen.getByRole('alert');
  expect(alert.textContent).toContain(PEER_WARNING);
  expect(alert.textContent).not.toContain('This policy selects by the selector of workload');
  // And beside the rule in the visual editor, as every rule comment is.
  fireEvent.click(screen.getByText('Visual Editor'));
  expect((await screen.findAllByText(PEER_WARNING)).length).toBeGreaterThan(0);
});
