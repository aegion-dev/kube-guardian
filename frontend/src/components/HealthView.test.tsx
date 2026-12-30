// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import { HealthView } from './HealthView';
import { sizeOf } from '../utils/setup';
import { NoSetup } from '../services/setupApi';
import type { Setup, SetupPart } from '../types/setup';

afterEach(cleanup);
const part = (o: Partial<SetupPart>): SetupPart => ({ id: 'x', title: 'X', state: 'ok', detail: '', lastAt: null, setting: '', logs: 'broker', ...o });
const setup = (parts: SetupPart[]): Setup => ({ asOf: '2026-12-30T00:00:00Z', parts, database: { bytes: 4.3 * 1024 ** 3, largestTables: [{ name: 'pod_traffic', bytes: 85 * 1048576 }] } });

test('puts problems first and says how to turn on what is off', async () => {
  render(<HealthView read={async () => setup([
    part({ id: 'a', title: 'Alerts', state: 'off', setting: 'broker.alerts.enabled' }),
    part({ id: 'b', title: 'Agents on the nodes', lastAt: new Date().toISOString() }),
    part({ id: 'c', title: 'Vulnerability scans', state: 'problem', detail: 'Nothing new in the last 2 days.', setting: 'supplychain.enabled', logs: 'supplychain' }),
  ])} />);
  const rows = within(await screen.findByRole('list', { name: 'Parts' })).getAllByRole('listitem').map((r) => r.textContent!);
  expect(rows[0]).toMatch(/Vulnerability scans Problem.*Log of: supplychain/);
  expect(rows[1]).toMatch(/Agents on the nodes Working.*just now/);
  expect(rows[2]).toContain('Turn it on with broker.alerts.enabled');
  screen.getByText('One part needs a look.');
  screen.getByText('Database: 4.3 GiB');
});

test('says nothing is fine when it could not ask', async () => {
  const { unmount } = render(<HealthView read={async () => { throw new Error('Could not reach the Broker.'); }} />);
  await screen.findByText(/Could not reach/);
  expect(screen.queryByText(/No problem/)).toBeNull();
  unmount();
  render(<HealthView read={async () => { throw new NoSetup('This Broker cannot say yet. Upgrade it.'); }} />);
  await screen.findByText(/Upgrade it/);
});

test('gives sizes in words', () => {
  expect([sizeOf(100), sizeOf(85 * 1048576), sizeOf(2.7 * 1024 ** 3)]).toEqual(['under 1 MiB', '85 MiB', '2.7 GiB']);
});
