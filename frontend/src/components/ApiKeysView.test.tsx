// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { ApiKeysView } from './ApiKeysView';
import type { ApiKey, ApiKeyList, NewApiKey } from '../types/apiKeys';

const LOCAL = { id: 'primary', name: 'Production' };
let clusters = [LOCAL];
vi.mock('../contexts/ClusterContext', () => ({ useCluster: () => ({ clusters }) }));
afterEach(() => { cleanup(); clusters = [LOCAL]; });

const DAY = 86_400_000;
const at = (days: number) => new Date(Date.now() + days * DAY).toISOString();
const key = (o: Partial<ApiKey> = {}): ApiKey => ({
  id: 3, name: 'grafana', hint: 'kgk_0a1b2c3d', namespaces: null, createdBy: 'ann@example.com', createdAt: at(-5),
  expiresAt: at(60), lastUsedAt: null, revokedAt: null, revokedBy: null, ...o,
});
const show = (items: ApiKey[], o: Partial<ApiKeyList> = {}, make?: (w: NewApiKey) => Promise<{ item: ApiKey; key: string }>) => {
  const api = {
    list: vi.fn(async (): Promise<ApiKeyList> => ({ enabled: true, maxDays: 366, requestsPerMinute: 600, items, ...o })),
    make: vi.fn(make ?? (async (w: NewApiKey) => ({ item: key({ name: w.name, namespaces: w.namespaces ?? null }), key: 'kgk_thewholekey' }))),
    revoke: vi.fn(async () => {}),
  };
  render(<ApiKeysView api={api} />);
  return api;
};
const table = async () => within(await screen.findByRole('table', { name: 'API keys' })).getAllByRole('row').slice(1);

test('says what each key reads, whose it is and whether it still works', async () => {
  show([
    key({ lastUsedAt: at(-1) }),
    key({ id: 2, name: 'shop', namespaces: ['shop', 'pay'], createdBy: '' }),
    key({ id: 1, name: 'old', revokedAt: at(-2), revokedBy: 'bea@example.com' }),
    key({ id: 0, name: 'past', expiresAt: at(-1) }),
  ]);
  const rows = await table();
  expect(rows[0].textContent).toContain('All namespaces');
  expect(rows[0].textContent).toContain('kgk_0a1b2c3d… by ann@example.com');
  expect(rows[1].textContent).toContain('shop, pay');
  expect(rows[1].textContent).toContain('by the CLI');
  expect(rows[1].textContent).toContain('Never');
  expect(rows[2].textContent).toMatch(/Revoked .* by bea@example.com/);
  expect(rows[3].textContent).toContain('Expired');
  // Only what still works can be revoked.
  expect(screen.getAllByRole('button', { name: /^Revoke/ })).toHaveLength(2);
});

test('shows a new key once, and not in the example', async () => {
  const api = show([]);
  fireEvent.change(await screen.findByLabelText('What is it for?'), { target: { value: ' grafana ' } });
  fireEvent.change(screen.getByLabelText('Only these namespaces'), { target: { value: 'shop, pay' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create key' }));
  expect((await screen.findByTestId('new-key')).textContent).toBe('kgk_thewholekey');
  expect(api.make).toHaveBeenCalledWith({ name: 'grafana', expiresInDays: 90, namespaces: ['shop', 'pay'] });
  expect(document.body.textContent!.split('kgk_thewholekey')).toHaveLength(2);
  expect(document.body.textContent).toContain('/v1/workloads?namespace=shop');
  fireEvent.click(screen.getByRole('button', { name: 'I have copied it' }));
  expect(document.body.textContent).not.toContain('kgk_thewholekey');
});

test('says why a key could not be made, and keeps what was typed', async () => {
  const api = show([], {}, () => Promise.reject(new Error('there is, or was, a key with this name')));
  fireEvent.change(await screen.findByLabelText('What is it for?'), { target: { value: 'grafana' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create key' }));
  expect((await screen.findByRole('alert')).textContent).toContain('a key with this name');
  expect(screen.getByLabelText<HTMLInputElement>('What is it for?').value).toBe('grafana');
  expect(api.list).toHaveBeenCalledTimes(2);
  // All of them is nothing sent, not an empty list.
  expect(api.make).toHaveBeenCalledWith({ name: 'grafana', expiresInDays: 90 });
});

test('asks before it revokes', async () => {
  const api = show([key()]);
  fireEvent.click(await screen.findByRole('button', { name: 'Revoke grafana' }));
  expect(api.revoke).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Keep' }));
  fireEvent.click(screen.getByRole('button', { name: 'Revoke grafana' }));
  fireEvent.click(screen.getByRole('button', { name: 'Revoke grafana' }));
  await waitFor(() => expect(api.revoke).toHaveBeenCalledWith(3));
});

test('says that keys are off, and offers none', async () => {
  show([key()], { enabled: false });
  expect((await screen.findByRole('alert')).textContent).toContain('takes no API keys');
  expect(screen.queryByRole('button', { name: 'Create key' })).toBeNull();
});

test('a failed read is no empty list', async () => {
  const api = { list: () => Promise.reject(new Error('Could not reach the Broker.')), make: vi.fn(), revoke: vi.fn() };
  render(<ApiKeysView api={api} />);
  expect((await screen.findByRole('alert')).textContent).toContain('Could not reach');
  expect(screen.queryByText('No keys yet')).toBeNull();
});

test('a key can be for other clusters too, if there are any', async () => {
  show([]);
  await screen.findByLabelText('What is it for?');
  expect(screen.queryByRole('checkbox')).toBeNull();
  cleanup();
  clusters = [LOCAL, { id: 'staging', name: 'Staging' }];
  const api = show([key({ clusters: ['staging', 'gone'] })]);
  expect((await table())[0].textContent).toContain('All namespacesAlso in Staging, gone (not set up, or not for your role)');
  fireEvent.change(screen.getByLabelText('What is it for?'), { target: { value: 'report' } });
  fireEvent.click(screen.getByLabelText('Staging'));
  fireEvent.click(screen.getByRole('button', { name: 'Create key' }));
  await waitFor(() => expect(api.make).toHaveBeenCalledWith({ name: 'report', expiresInDays: 90, clusters: ['staging'] }));
});
