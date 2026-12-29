import { beforeEach, expect, test, vi } from 'vitest';

const refused = Object.assign(new Error('Request failed with status code 403'), { response: { status: 403 } });
vi.mock('../services/api', () => ({ apiClient: { getServiceByIP: vi.fn(), getPodDetailsByIP: vi.fn(), getAllPods: vi.fn() } }));

import { apiClient } from '../services/api';
import { createRowIdentityResolver } from './trafficIdentity';
import { generateNetworkPolicy, policyToYAML } from './networkPolicyGenerator';
import { ciliumPolicyToYAML, generateCiliumNetworkPolicy } from './ciliumPolicyGenerator';
import type { NetworkTraffic, PodInfo, ServiceInfo } from '../types';

// Someone whose role has the namespace `shop` only. Its pod talks to a Service
// and a pod of `pay`, which are in neither listing.
const web: PodInfo = { pod_name: 'web', pod_namespace: 'shop', pod_ip: '10.0.0.1', time_stamp: '2026-09-01T00:00:00', started_at: '2026-01-01T00:00:00', node_name: 'n', is_dead: false, pod_obj: { metadata: { labels: { app: 'web' } } } };
const services: ServiceInfo[] = [];
const at = '2026-09-01T00:00:00';
const row = (over: Partial<NetworkTraffic>): NetworkTraffic => ({ uuid: 'u', pod_name: 'web', pod_namespace: 'shop', pod_ip: '10.0.0.1', pod_port: '0', ip_protocol: 'TCP', traffic_type: 'EGRESS', traffic_in_out_ip: '10.96.0.9', traffic_in_out_port: '443', decision: 'ALLOW', time_stamp: at, ...over });
const unattributed = (ip: string) => ({ isExternal: true, unattributed: { ip, at, reason: 'other-namespace' } });

beforeEach(() => {
  vi.mocked(apiClient.getServiceByIP).mockReset().mockRejectedValue(refused);
  vi.mocked(apiClient.getPodDetailsByIP).mockReset().mockRejectedValue(refused);
  vi.mocked(apiClient.getAllPods).mockReset().mockResolvedValue([]);
});

const none = () => Promise.resolve(null);

test('an address in no listing is never called external, whatever the Broker answers', async () => {
  for (const pods of [[web], []]) {
    for (const answer of [() => Promise.reject(refused), none]) {
      vi.mocked(apiClient.getServiceByIP).mockImplementation(answer);
      vi.mocked(apiClient.getPodDetailsByIP).mockImplementation(answer);
      const r = await createRowIdentityResolver({ pods, services, partial: true });
      expect(await r.resolve(row({}))).toMatchObject({ isExternal: true, unattributed: { ip: '10.96.0.9', at, reason: expect.any(String) } });
      if (answer === none) expect(await r.resolve(row({ traffic_in_out_ip: '8.8.8.8' }))).toEqual({ isExternal: true });
    }
  }
});

test('an address the Broker says is in another namespace is not external, public or not', async () => {
  for (const pods of [[web], []]) {
    for (const held of ['getServiceByIP', 'getPodDetailsByIP'] as const) {
      vi.mocked(apiClient.getServiceByIP).mockResolvedValue(null);
      vi.mocked(apiClient.getPodDetailsByIP).mockResolvedValue(null);
      vi.mocked(apiClient[held]).mockRejectedValue(refused);
      const r = await createRowIdentityResolver({ pods, services, partial: true });
      expect(await r.resolve(row({ traffic_in_out_ip: '203.0.113.9' })), held).toEqual(unattributed('203.0.113.9'));
    }
  }
});

test('stored peers of another namespace have nothing to select, and say why', async () => {
  const r = await createRowIdentityResolver({ pods: [web], services, partial: true });
  expect(await r.resolve(row({ peer_kind: 'service', peer_namespace: 'pay', peer_name: 'api' }))).toEqual({ isExternal: true, unattributed: { ...unattributed('10.96.0.9').unattributed, service: 'pay/api' } });
  expect(await r.resolve(row({ traffic_in_out_ip: '10.0.0.9', peer_kind: 'pod', peer_namespace: 'pay', peer_name: 'api-1' }))).toEqual(unattributed('10.0.0.9'));
});

test('the policy names a Service it cannot select', async () => {
  const pod = { pod: web, traffic: [row({ peer_kind: 'service', peer_namespace: 'pay', peer_name: 'api' })] } as never;
  expect(policyToYAML(await generateNetworkPolicy(pod, { pods: [web], services, partial: true }))).toContain("ClusterIP of Service pay/api, selector unknown: will not match after DNAT; replace with the Service's selector");
});

test('both kinds of policy say it above the rule, and only then', async () => {
  const pod = { pod: web, traffic: [row({})] } as never;
  const note = 'unattributed peer 10.96.0.9 at 2026-09-01T00:00:00 (may be in a namespace your role does not have)';
  const limited = { pods: [web], services, partial: true };
  expect(policyToYAML(await generateNetworkPolicy(pod, limited))).toContain(note);
  expect(ciliumPolicyToYAML(await generateCiliumNetworkPolicy(pod, limited))).toContain(note);
  const all = { pods: [web], services };
  expect(policyToYAML(await generateNetworkPolicy(pod, all))).not.toContain('unattributed');
});
