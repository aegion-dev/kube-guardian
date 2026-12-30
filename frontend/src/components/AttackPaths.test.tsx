// @vitest-environment jsdom
import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { AttackPaths } from './AttackPaths';
import { AttackPathPanel } from './Profile/AttackPathPanel';
import { VulnApi, VulnApiError } from '../services/vulnApi';
import type { AttackPath, AttackPaths as Paths } from '../types/attackPath';

afterEach(cleanup);

const path: AttackPath = {
  state: 'path', scope: 'public', exploitable: 1, notJudged: [], reason: '', doubts: [], scan: 'complete',
  gains: [{ kind: 'permissions', findingId: 'rbac.secretsAccess', title: 'ServiceAccount web can read Secrets' }],
};
const NONE = { path: 0, exposed: 0, exposedNotJudged: 0, none: 0, unknown: 0, notReported: 0 };
const page = (n: number, counts: Partial<Paths['counts']> = {}): Paths => ({
  items: Array.from({ length: n }, (_, i) => ({ namespace: 'shop', kind: 'Deployment', name: `web-${i}`, attackPath: path, computedAt: '2026-12-29T10:00:00Z' })),
  counts: { ...NONE, path: n, ...counts },
});
const show = (answer: () => Promise<Paths>) => {
  const api = new VulnApi();
  vi.spyOn(api, 'listAttackPaths').mockImplementation(answer);
  return render(<AttackPaths api={api} />);
};

it('lists the paths and links to the workload', async () => {
  show(async () => page(1, { exposed: 2, exposedNotJudged: 1, unknown: 1, notReported: 2 }));
  const link = await screen.findByRole('link', { name: /shop\/web-0/ });
  expect(link.getAttribute('href')).toContain('#/workload?');
  expect(link.textContent).toContain('From the internet');
  expect(link.textContent).toContain('1 vulnerability known or likely to be exploited');
  expect(link.textContent).toContain('can read Secrets');
  expect(screen.getByText(/^2 more workloads can be reached and have a vulnerability/)).toBeTruthy();
  expect(screen.getByText(/^1 more workload can be reached and has such .* not everything/)).toBeTruthy();
  expect(screen.getByText('For 3 more workloads kguardian cannot tell.')).toBeTruthy();
});

it('shows ten, then all', async () => {
  show(async () => page(12, { path: 600 }));
  expect(await screen.findAllByRole('link')).toHaveLength(10);
  fireEvent.click(screen.getByRole('button', { name: 'Show all 12' }));
  expect(screen.getAllByRole('link')).toHaveLength(12);
  expect(screen.getByText('588 more not listed.')).toBeTruthy();
});

it('does not call an unasked question a clean answer', async () => {
  show(async () => page(0, { notReported: 7 }));
  expect(await screen.findByText(/evaluator.outsideAccess.enabled/)).toBeTruthy();
  expect(screen.queryByText(/No workload was found/)).toBeNull();
});

it('says what is unknown next to an empty list', async () => {
  show(async () => page(0, { none: 4, unknown: 1 }));
  expect(await screen.findByText('No workload was found with all three.')).toBeTruthy();
  expect(screen.getByText('For 1 workload kguardian cannot tell.')).toBeTruthy();
});

it('tells a failed read from an older Broker', async () => {
  show(async () => { throw new VulnApiError(500, 'error', 'boom'); });
  expect((await screen.findByRole('alert')).textContent).toContain('boom');
  cleanup();
  const { container } = show(async () => { throw new VulnApiError(404, 'unsupported', 'old'); });
  await vi.waitFor(() => expect(container.innerHTML).toBe(''));
});

it('walks through the steps on the workload', () => {
  const open = vi.fn();
  const { rerender, container } = render(<AttackPathPanel path={path} onOpenTab={open} />);
  expect(screen.getByTestId('attack-path-state').textContent).toBe('An attacker from outside could get in here and gain something.');
  fireEvent.click(screen.getByRole('button', { name: 'Something to gain' }));
  expect(open).toHaveBeenCalledWith('rbac');
  rerender(<AttackPathPanel path={{ ...path, state: 'exposed', gains: [], notJudged: ['node', 'secrets'] }} onOpenTab={open} />);
  expect(screen.getByText('Not fully checked: access to its node, secrets.')).toBeTruthy();
  rerender(<AttackPathPanel path={{ ...path, state: 'unknown', scope: null, reason: 'a pod is starting' }} onOpenTab={open} />);
  expect(screen.getByTestId('attack-path-state').textContent).toBe('kguardian cannot tell. Why: a pod is starting.');
  rerender(<AttackPathPanel path={{ ...path, exploitable: 0, scan: 'unrated', doubts: ['there may be other ways in: why'] }} onOpenTab={open} />);
  expect(screen.getByText(/only Grype says/)).toBeTruthy();
  expect(screen.getByText('there may be other ways in: why.')).toBeTruthy();
  rerender(<AttackPathPanel path={{ ...path, exploitable: 0, scan: 'partial' }} onOpenTab={open} />);
  expect(screen.getByText(/which is not everything/)).toBeTruthy();
  rerender(<AttackPathPanel path={undefined} onOpenTab={open} />);
  expect(container.innerHTML).toBe('');
});

const db: AttackPath = {
  ...path, state: 'through', scope: null, noWayIn: true, throughTotal: 1, throughGap: '',
  through: [{ namespace: 'shop', kind: 'Deployment', name: 'web', scope: 'public', ports: ['TCP/5432'] }],
};

it('lists a path through another workload', async () => {
  const data = page(1, { path: 0, through: 3, unknown: 1 });
  data.items[0].attackPath = db;
  show(async () => data);
  const link = await screen.findByRole('link');
  expect(link.textContent).toContain('Through shop/web, which connects to it');
  expect(link.textContent).toContain('From the internet');
  expect(screen.getByText('2 more not listed.')).toBeTruthy();
  expect(screen.getByText('For 1 more workload kguardian cannot tell.')).toBeTruthy();
});

it('names the workload before it', () => {
  const { rerender } = render(<AttackPathPanel path={db} onOpenTab={vi.fn()} />);
  expect(screen.getByTestId('attack-path-state').textContent).toContain('through another workload');
  expect(screen.getByText('None of its own is known')).toBeTruthy();
  expect(screen.getByRole('link', { name: 'shop/web' }).getAttribute('href')).toContain('name=web');
  expect(screen.getByText(/so does a network policy/)).toBeTruthy();
  // One that could not be judged is said, where it matters.
  const gap = 'for one of the workloads that connect to it kguardian cannot tell';
  rerender(<AttackPathPanel path={{ ...db, state: 'unknown', reason: gap, through: [], throughTotal: 0, throughGap: gap }} onOpenTab={vi.fn()} />);
  expect(screen.getAllByText(new RegExp(gap)).length).toBe(2);
  rerender(<AttackPathPanel path={{ ...db, state: 'unknown', exploitable: null, scan: 'missing', reason: 'its images were not scanned' }} onOpenTab={vi.fn()} />);
  expect(screen.getByRole('link', { name: 'shop/web' })).toBeTruthy();
  rerender(<AttackPathPanel path={{ ...db, throughTotal: 3 }} onOpenTab={vi.fn()} />);
  expect(screen.getByText(/has to stop each of the workloads/)).toBeTruthy();
  rerender(<AttackPathPanel path={{ ...db, noWayIn: false }} onOpenTab={vi.fn()} />);
  expect(screen.queryByText(/network policy/)).toBeNull();
  rerender(<AttackPathPanel path={{ ...db, state: 'none', gains: [], throughGap: gap }} onOpenTab={vi.fn()} />);
  expect(screen.queryByText(new RegExp(gap))).toBeNull();
  expect(screen.queryByRole('link')).toBeNull();
});

it('does not name one the reader may not see', async () => {
  const hidden: AttackPath = { ...db, through: [{ namespace: null, kind: null, name: null, scope: 'public', ports: [] }] };
  render(<AttackPathPanel path={hidden} onOpenTab={vi.fn()} />);
  expect(screen.getByText(/A workload in another namespace/)).toBeTruthy();
  expect(screen.queryByRole('link')).toBeNull();
  const data = page(1, { path: 0, through: 1 });
  data.items[0].attackPath = hidden;
  show(async () => data);
  expect((await screen.findByRole('link')).textContent).toContain('Through a workload in another namespace');
});
