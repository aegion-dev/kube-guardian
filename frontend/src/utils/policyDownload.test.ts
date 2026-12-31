import { beforeEach, expect, test, vi } from 'vitest';
import type { PodNodeData } from '../types';

const getPodPolicy = vi.fn();
vi.mock('../services/api', () => ({ apiClient: { getPodPolicy: (...a: unknown[]) => getPodPolicy(...a) }, default: {} }));

import { policiesOf } from './policyDownload';

const w = (name: string, ns = 'shop') => ({ pod: { pod_name: `${name}-0`, pod_namespace: ns, pod_identity: name } }) as unknown as PodNodeData;
const made = (name: string, flows = 1, truncated = false) => ({
  namespace: 'shop', flows, truncated,
  comments: { header: [], ingress: [], egress: [] },
  policy: { spec: { podSelector: { matchLabels: { app: name } }, policyTypes: ['Ingress'], ingress: [{ from: [{ podSelector: { matchLabels: { app: 'x' } } }], ports: [{ protocol: 'TCP', port: 80 }] }] } },
});

beforeEach(() => {
  getPodPolicy.mockReset();
});

test('one document for each workload, in order, and a word for each one left out', async () => {
  getPodPolicy.mockImplementation((pod: string) => {
    if (pod === 'gone-0') return Promise.reject({ response: { status: 404 } });
    if (pod === 'idle-0') return Promise.resolve(made('idle', 0));
    return new Promise((r) => setTimeout(() => r(made(pod.slice(0, -2), 1, pod === 'b-0')), pod === 'a-0' ? 20 : 0));
  });
  const seen: number[] = [];
  const f = await policiesOf(['a', 'gone', 'b', 'idle', 'c'].map((n) => w(n)), 'audit', (n) => seen.push(n));
  expect(f.count).toBe(3);
  expect(f.text.match(/^kind: .*/gm)).toEqual(Array(3).fill('kind: AuditNetworkPolicy'));
  expect(f.text.match(/\w+-policy/g)).toEqual(['a-policy', 'b-policy', 'c-policy']);
  expect(f.text.split('---\n')).toHaveLength(3);
  expect(f.text.match(/newest part/g)).toHaveLength(1);
  expect(f.left.map((l) => l.name)).toEqual(['shop/gone', 'shop/idle']);
  expect(f.text).toMatch(/^# left out: shop\/gone: .*\n# left out: shop\/idle: no traffic was seen/);
  expect(seen).toEqual([1, 2, 3, 4, 5]);
});
