// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { AccessLogView } from './AccessLogView';
import { VulnApiError } from '../services/vulnApi';
import type { AccessEntry, AccessLogPage, AccessLogQuery } from '../types/accessLog';

afterEach(cleanup);

const entry = (o: Partial<AccessEntry> = {}): AccessEntry => ({
  id: 9, firstAt: '2026-12-29T06:00:00Z', lastAt: '2026-12-29T06:04:00Z', count: 1, action: 'view', method: 'GET',
  route: '/compliance', target: '/compliance', status: 200, credential: 'read', reportedUser: 'ann@example.com', client: '10.0.0.7', ...o,
});
const page = (o: Partial<AccessLogPage> = {}): AccessLogPage => ({ enabled: true, keptDays: 365, lost: 0, items: [entry()], nextBefore: null, ...o });
const show = (answer: (q: AccessLogQuery) => AccessLogPage | Error) => {
  const api = { getAccessLog: vi.fn((q: AccessLogQuery) => { const r = answer(q); return r instanceof Error ? Promise.reject(r) : Promise.resolve(r); }) };
  render(<AccessLogView api={api} />);
  return api;
};

test('says who did what, and how it ended', async () => {
  show(() => page({
    items: [
      entry({ count: 12 }),
      entry({ id: 8, action: 'export', route: '/images/{digest}/sbom/cyclonedx', target: '/images/sha256:aa/sbom/cyclonedx' }),
      entry({ id: 7, action: 'refused', route: '/access-log', target: '/access-log', status: 403 }),
      entry({ id: 6, action: 'refused', route: '', target: '', status: 401, credential: 'none', reportedUser: '' }),
      entry({ id: 4, action: 'lost', route: '', target: '', status: 0, credential: 'none', reportedUser: '' }),
      entry({ id: 5, credential: 'read', reportedUser: 'component:evaluator', route: '/workloads/{namespace}/{kind}/{name}/profile' }),
    ],
  }));
  const rows = within(await screen.findByRole('table', { name: 'Access log' })).getAllByRole('row').slice(1).map((r) => r.textContent);
  expect(rows[0]).toContain('12 times until');
  expect(rows[0]).toContain('ann@example.com');
  expect(rows[0]).toContain('Viewed compliance report');
  expect(rows[1]).toContain('Exported bill of materials');
  expect(rows[2]).toContain('Was refused: this log, not allowed');
  expect(rows[3]).toContain('no valid token');
  // They can have had a valid token.
  expect(rows[4]).toContain('several callers');
  expect(rows[4]).not.toContain('no valid token');
  expect(rows[5]).toContain('kguardian evaluator');
  expect(screen.getByText(/kept for 365 days/)).toBeTruthy();
});

test('filters at the Broker, and pages on from the same start', async () => {
  const api = show((q) => page(q.before ? { items: [entry({ id: 1, reportedUser: 'old@example.com' })] } : { nextBefore: 9 }));
  fireEvent.click(await screen.findByRole('button', { name: 'Show older entries' }));
  expect(await screen.findByText('old@example.com')).toBeTruthy();
  expect(screen.getByText('ann@example.com')).toBeTruthy();
  const [first, second] = api.getAccessLog.mock.calls.map((c) => c[0]);
  expect(second).toEqual({ ...first, before: 9 });
  expect(screen.queryByRole('button', { name: 'Show older entries' })).toBeNull();

  fireEvent.click(screen.getByRole('button', { name: 'Exports' }));
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: ' ann@example.com ' } });
  fireEvent.submit(screen.getByRole('searchbox'));
  fireEvent.change(screen.getByRole('combobox'), { target: { value: '0' } });
  await screen.findByRole('table');
  expect(api.getAccessLog.mock.lastCall?.[0]).toEqual({ since: undefined, action: 'export', user: 'ann@example.com', before: undefined, limit: 100 });
});

test('a log that leaves something out, is off, empty or not readable says so', async () => {
  show(() => page({ lost: 3 }));
  expect((await screen.findByRole('alert')).textContent).toContain('3 requests in this time are not listed');
  cleanup();
  show(() => page({ enabled: false }));
  expect((await screen.findByRole('alert')).textContent).toContain('is not logging');
  cleanup();
  show(() => page({ items: [] }));
  expect(await screen.findByText('No entries')).toBeTruthy();
  cleanup();
  show(() => new VulnApiError(403, 'auth', 'Your role does not include it.'));
  expect(await screen.findByText('The access log was refused')).toBeTruthy();
  cleanup();
  show(() => new Error('no route'));
  expect(await screen.findByText(/no route/)).toBeTruthy();
});
