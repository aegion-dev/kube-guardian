// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { ConnectionGuardPanel } from './ConnectionGuardPanel';
import type { GuardedConnection, ProfileConnectionGuard } from '../../types/profile';

afterEach(cleanup);

const connection: GuardedConnection = {
  container: 'web', address: '10.0.0.2', port: 5432, protocol: 'TCP',
  peer: { kind: 'pod', namespace: 'shop', workloadKind: 'StatefulSet', name: 'db' },
  process: 'psql', blocked: true, count: 5,
  firstSeen: '2026-12-28T10:00:00Z', lastSeen: '2026-12-28T10:00:05Z',
};
const guard = (g: Partial<ProfileConnectionGuard>): ProfileConnectionGuard => ({ mode: 'audit', connections: [], connectionsTotal: 0, connectionsComplete: true, ...g });

test('nothing is shown for a workload the guard never covered', () => {
  const { container } = render(<><ConnectionGuardPanel guard={null} /><ConnectionGuardPanel guard={undefined} /></>);
  expect(container.textContent).toBe('');
});

test('where to, who that is, by what and how often', () => {
  const connections: GuardedConnection[] = [
    connection,
    { ...connection, address: '2001:db8::7', port: 443, peer: null, process: '', container: '', blocked: false, count: 1 },
    { ...connection, address: null, port: 0, protocol: 'raw', peer: null },
    { ...connection, address: '192.168.0.4', peer: { kind: 'node', namespace: 'kube-system', workloadKind: 'DaemonSet', name: 'proxy' } },
  ];
  render(<ConnectionGuardPanel guard={guard({ connections, connectionsTotal: 4 })} />);
  const [a, b, c, d] = screen.getAllByRole('listitem').map((li) => li.textContent);
  expect(a).toMatch(/^Refused10\.0\.0\.2:5432 TCPcontainer webStatefulSet shop\/db, first tried by psql, at least 5 times, last /);
  expect(b).toMatch(/^Let through\[2001:db8::7\]:443 TCPnot an address of a pod or Service that kguardian knows, first tried by an unknown process, once, last /);
  expect(c).toMatch(/^RefusedRaw packets, to an address that is not known/);
  expect(d).not.toContain('proxy');
  expect(screen.queryByTestId('connection-guard-more')).toBeNull();
});

test('an empty list is only good news while a policy is held to everywhere', () => {
  for (const mode of ['audit', 'block'] as const) {
    render(<ConnectionGuardPanel guard={guard({ mode })} />);
    expect(screen.getByText('None so far.')).toBeTruthy();
    cleanup();
  }
  for (const mode of ['noPolicy', 'unavailable', null] as const) {
    render(<ConnectionGuardPanel guard={guard({ mode })} />);
    expect(screen.queryByText('None so far.')).toBeNull();
    expect(screen.getByTestId('connection-guard-mode').dataset.mode).toBe(mode ?? 'none');
    cleanup();
  }
  render(<ConnectionGuardPanel guard={guard({ connectionsComplete: false })} />);
  expect(screen.queryByText('None so far.')).toBeNull();
});

test('says when the list is short', () => {
  render(<ConnectionGuardPanel guard={guard({ connections: [connection], connectionsTotal: 100, connectionsComplete: false })} />);
  expect(screen.getByTestId('connection-guard-more').textContent).toBe('99 more not listed. There can be more: kguardian keeps a limited number, and for a time it had no rules to judge by or lost reports. The Controller log can have more.');
});
