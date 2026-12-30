import { expect, test, vi } from 'vitest';
import { apiClient } from './api';
import { buildPeerIndex, indexedPod } from '../utils/peerResolution';
import type { PodInfo } from '../types';

const rows = [
  { pod_name: 'redis-0', pod_namespace: 'prod' },
  { pod_name: 'redis-0', pod_namespace: 'staging' },
];

test('a pod is asked for with its namespace, and rows of its namesake are left out', async () => {
  const get = vi.fn(async (path: string, ...rest: unknown[]) => (void rest, { data: path.startsWith('/pod/name/') ? rows[1] : rows }));
  (apiClient as unknown as { client: { get: typeof get } }).client = { get };
  expect(await apiClient.getPodTrafficByName('redis-0', 'prod')).toEqual([rows[0]]);
  expect(await apiClient.getPodSyscalls('redis-0', 'staging')).toEqual([rows[1]]);
  // An older Broker answers with whichever it has.
  expect(await apiClient.getPodDetailsByName('redis-0', 'prod')).toBeNull();
  expect(await apiClient.getPodDetailsByName('redis-0', 'staging')).toEqual(rows[1]);
  expect(get.mock.calls.map((c) => c[1])).toEqual(
    ['prod', 'staging', 'prod', 'staging'].map((namespace) => ({ params: { namespace } })));
});

test('a name alone finds a pod only when no other pod has it', () => {
  const index = buildPeerIndex([...rows, { pod_name: 'web', pod_namespace: 'prod' }] as PodInfo[]);
  expect(indexedPod(index, 'redis-0', 'staging')).toBe(index.pods[1]);
  expect(indexedPod(index, 'redis-0')).toBeUndefined();
  expect(indexedPod(index, 'web')).toBe(index.pods[2]);
});
