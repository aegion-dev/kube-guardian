import { expect, test, vi } from 'vitest';
import { apiClient } from './api';

const rows = [
  { pod_name: 'redis-0', pod_namespace: 'prod' },
  { pod_name: 'redis-0', pod_namespace: 'staging' },
];

test('a pod is asked for with its namespace, and rows of its namesake are left out', async () => {
  const get = vi.fn(async (...asked: unknown[]) => (void asked, { data: rows }));
  (apiClient as unknown as { client: { get: typeof get } }).client = { get };
  expect(await apiClient.getPodTrafficByName('redis-0', 'prod')).toEqual([rows[0]]);
  expect(await apiClient.getPodSyscalls('redis-0', 'staging')).toEqual([rows[1]]);
  expect(get.mock.calls.map((c) => c[1])).toEqual(
    ['prod', 'staging'].map((namespace) => ({ params: { namespace } })));
});

test('a policy is asked for with every pod it is to be made from', async () => {
  const get = vi.fn(async (...asked: unknown[]) => (void asked, { data: 'made' }));
  (apiClient as unknown as { client: { get: typeof get } }).client = { get };
  expect(await apiClient.getPodPolicy('web-1', 'shop', 'cilium', ['web-1', 'web-2'])).toBe('made');
  await apiClient.getPodPolicy('web-1', undefined, 'kubernetes', ['web-1']);
  expect(get.mock.calls).toEqual([
    ['/pod/policy/web-1', { params: { type: 'cilium', namespace: 'shop', pods: 'web-1,web-2' } }],
    ['/pod/policy/web-1', { params: { type: 'kubernetes' } }],
  ]);
});
