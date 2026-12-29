// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { FileChangesPanel } from './FileChangesPanel';
import type { ProfileFileChanges } from '../../types/profile';

afterEach(cleanup);

const change = {
  container: 'web', path: '/etc/passwd', change: 'write', kind: 'logins', process: 'sh',
  count: 5, firstSeen: '2026-12-28T10:00:00Z', lastSeen: '2026-12-28T10:00:05Z',
};
const files = (f: Partial<ProfileFileChanges>): ProfileFileChanges => ({ mode: 'on', changes: [], changesTotal: 0, changesComplete: true, ...f });

test('nothing is shown for a workload that was never watched', () => {
  const { container } = render(<><FileChangesPanel files={null} /><FileChangesPanel files={undefined} /></>);
  expect(container.textContent).toBe('');
});

test('what was changed, how, by what and how often', () => {
  render(<FileChangesPanel files={files({ changes: [change, { ...change, path: '/usr/bin/ls', change: 'replace', kind: 'programs', process: '', container: '', count: 1 }], changesTotal: 2 })} />);
  const [a, b] = screen.getAllByRole('listitem').map((li) => li.textContent);
  expect(a).toMatch(/^Opened for writing\/etc\/passwdcontainer webdecides who may log in, by sh, at least 5 times, last /);
  expect(b).toMatch(/^Replaced\/usr\/bin\/lsprogram or library, by an unknown process, once, last /);
  expect(screen.queryByTestId('file-changes-more')).toBeNull();
});

test('an empty list is only good news while every node sees all changes', () => {
  render(<FileChangesPanel files={files({})} />);
  expect(screen.getByText('None so far.')).toBeTruthy();
  for (const mode of ['writesOnly', 'unavailable', null] as const) {
    cleanup();
    render(<FileChangesPanel files={files({ mode })} />);
    expect(screen.queryByText('None so far.')).toBeNull();
    expect(screen.getByTestId('file-changes-mode').dataset.mode).toBe(mode ?? 'none');
  }
});

test('an empty list with lost reports is no good news', () => {
  render(<FileChangesPanel files={files({ changesComplete: false })} />);
  expect(screen.queryByText('None so far.')).toBeNull();
  expect(screen.getByTestId('file-changes-more').textContent).toContain('reports were lost');
});

test('says when the list is short', () => {
  render(<FileChangesPanel files={files({ changes: [change], changesTotal: 100, changesComplete: false })} />);
  expect(screen.getByTestId('file-changes-more').textContent).toBe('99 more not listed. There were more than kguardian keeps, or reports were lost.');
});
