// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { ExecGuardPanel } from './ExecGuardPanel';
import type { ProfileExecGuard } from '../../types/profile';

afterEach(cleanup);

const program = {
  container: 'web', path: '/tmp/x', origin: 'writableLayer', process: 'sh', byLoader: false,
  blocked: true, count: 5, firstSeen: '2026-12-28T10:00:00Z', lastSeen: '2026-12-28T10:00:05Z',
};
const guard = (g: Partial<ProfileExecGuard>): ProfileExecGuard => ({ mode: 'block', programs: [], programsTotal: 0, programsComplete: true, ...g });

test('nothing is shown for a workload the guard never covered', () => {
  const { container } = render(<><ExecGuardPanel guard={null} /><ExecGuardPanel guard={undefined} /></>);
  expect(container.textContent).toBe('');
});

test('a refused and a reported program', () => {
  render(<ExecGuardPanel guard={guard({ programs: [program, { ...program, path: '/dev/y', origin: 'dev', blocked: false, byLoader: true, count: 1 }], programsTotal: 2 })} />);
  const [a, b] = screen.getAllByRole('listitem').map((li) => li.textContent);
  expect(a).toMatch(/^Refused\/tmp\/xcontainer webwritten after the container was created, started by sh, at least 5 times, last /);
  expect(b).toMatch(/^Ran\/dev\/ycontainer webin \/dev, or another file every container is given, started by sh through the dynamic loader, once, last /);
  expect(screen.queryByTestId('exec-guard-more')).toBeNull();
});

test('an empty list is only good news while the guard works', () => {
  render(<ExecGuardPanel guard={guard({})} />);
  expect(screen.getByText('None so far.')).toBeTruthy();
  for (const mode of ['unavailable', null] as const) {
    cleanup();
    render(<ExecGuardPanel guard={guard({ mode })} />);
    expect(screen.queryByText('None so far.')).toBeNull();
    expect(screen.getByTestId('exec-guard-mode').textContent).toMatch(mode ? /cannot run it/ : /not known/);
  }
});

test('says when the list is short', () => {
  render(<ExecGuardPanel guard={guard({ programs: [program], programsTotal: 100, programsComplete: false })} />);
  expect(screen.getByTestId('exec-guard-more').textContent).toBe('99 more not listed. There were more than kguardian keeps, or reports were lost. The Controller log can have more.');
});
