// @vitest-environment jsdom
import { afterEach, describe, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { ComplianceView } from './ComplianceView';
import { replayVulnApi } from '../fixtures/vulns';
import { answer } from '../fixtures/replay';
import { complianceCsv } from '../utils/complianceCsv';
import type { ComplianceControl, ComplianceHistory, ComplianceReport, ComplianceResult } from '../types/compliance';

afterEach(cleanup);

const control = (over: Partial<ComplianceControl>): ComplianceControl => ({ id: '5.2.2', title: 'No privileged containers', note: null, checks: ['privileged'], status: 'failing', pass: 1, fail: 1, accepted: 0, unknown: 1, ...over });
const report = (over: Partial<ComplianceReport> = {}): ComplianceReport => ({
  generatedAt: '2026-12-28T10:00:00Z', namespace: null, disclaimer: 'It is not a statement of compliance.',
  workloads: { total: 3, evaluated: 2, truncated: false }, oldestEvidenceAt: '2026-12-28T09:00:00Z',
  checks: [{ id: 'privileged', title: 'No privileged container', pass: 1, fail: 1, accepted: 0, unknown: 1 }],
  exceptions: [], exceptionsError: null,
  frameworks: [{
    id: 'cis', name: 'CIS v1.12', reference: 'https://example.com', summary: { passing: 1, failing: 1, accepted: 0, unknown: 1, notAssessed: 1 },
    controls: [control({ id: '5.6.4', title: 'Default namespace', status: 'passing', pass: 3, fail: 0, unknown: 0 }), control({ id: '5.1.6', title: 'Tokens', status: 'unknown', fail: 0 }), control({})],
    notAssessed: [{ id: '5.3.2', title: 'NetworkPolicies', reason: 'Not read.' }],
  }],
  ...over,
});
const result = (name: string, evidence: string | null): ComplianceResult => ({ namespace: 'shop', kind: 'Deployment', name, computedAt: '2026-12-28T09:59:00Z', results: [{ check: 'privileged', status: 'fail', evidence, exception: null }] });
const show = (answers: ReturnType<typeof answer>[], props: Partial<Parameters<typeof ComplianceView>[0]> = {}) =>
  render(<ComplianceView namespace="shop" allNamespaces onFrameworkChange={() => {}} onOpenWorkload={() => {}} api={replayVulnApi(answers).api} {...props} />);

describe('Compliance', () => {
  test('failing first, passing last, gaps and missing evidence said, and no score', async () => {
    show([answer('GET /compliance', report())]);
    const rows = await screen.findAllByTestId('control-row');
    expect(rows.map((r) => within(r).getByText(/^(Failing|Unknown|Passing)$/).textContent)).toEqual(['Failing', 'Unknown', 'Passing']);
    expect(screen.getByText(/1 of them has no current evidence/)).toBeTruthy();
    expect(screen.getByText('It is not a statement of compliance.')).toBeTruthy();
    expect(within(screen.getByRole('region', { name: 'Not assessed' })).getByText('5.3.2')).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/%|\bcompliant\b/i);
  });

  test('a control opens to its failing workloads, which link to the profile', async () => {
    const open = vi.fn();
    show([answer('GET /compliance?namespace=shop', report()), answer('GET /compliance/results?framework=cis&control=5.2.2&namespace=shop&status=fail&limit=50', { items: [result('web', 'app')], nextAfter: null })], { allNamespaces: false, onOpenWorkload: open });
    fireEvent.click(await screen.findByRole('button', { name: /No privileged containers/ }));
    fireEvent.click(await screen.findByRole('button', { name: /shop\/web/ }));
    expect(open).toHaveBeenCalledWith('shop', 'Deployment', 'web');
    expect(screen.getByText('app')).toBeTruthy();
  });

  test('a control about nodes counts and names nodes, which link nowhere', async () => {
    const r = report();
    r.frameworks[0].controls = [control({ id: '4.2.1', title: 'Kubelet refuses anonymous requests', checks: ['kubeletAnonymousAuth'], counts: 'nodes', pass: 2, fail: 1, unknown: 0 })];
    const node: ComplianceResult = { namespace: '', kind: 'Node', name: 'cp-1', computedAt: null, results: [{ check: 'kubeletAnonymousAuth', status: 'fail', evidence: 'they are accepted', exception: null }] };
    show([answer('GET /compliance', r), answer('GET /compliance/results?framework=cis&control=4.2.1&status=fail&limit=50', { items: [node], nextAfter: null })]);
    expect((await screen.findByTestId('control-row')).textContent).toContain('1 failing, 2 passing nodes');
    fireEvent.click(screen.getByRole('button', { name: /Kubelet refuses/ }));
    expect(await screen.findByText('cp-1')).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Node' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /cp-1/ })).toBeNull();
  });

  test('an accepted failure is not passing, and says who accepted it and until when', async () => {
    const r = report({
      exceptions: [
        { namespace: 'shop', kind: 'Deployment', name: 'web', checks: ['privileged'], reason: 'Needs the device', owner: 'platform', expires: '2027-03-31', status: 'active', accepted: 1, problem: null },
        { namespace: 'old', kind: null, name: null, checks: ['privileged'], reason: 'x', owner: 'y', expires: '2026-01-01', status: 'expired', accepted: 0, problem: null },
        { namespace: null, kind: null, name: null, checks: [], reason: null, owner: null, expires: null, status: 'invalid', accepted: 0, problem: 'exception 3: owner is empty' },
        { namespace: null, node: '*', kind: null, name: null, checks: ['kubeletAnonymousAuth'], reason: 'x', owner: 'y', expires: '2027-03-31', status: 'active', accepted: 3, problem: null },
      ],
    });
    r.frameworks[0].controls = [control({ status: 'accepted', fail: 0, unknown: 0, accepted: 1 })];
    const accepted = result('web', 'container app');
    accepted.results[0] = { check: 'privileged', status: 'accepted', evidence: 'container app', exception: { reason: 'Needs the device', owner: 'platform', expires: '2027-03-31' } };
    show([answer('GET /compliance', r), answer('GET /compliance/results?framework=cis&control=5.2.2&status=accepted&limit=50', { items: [accepted], nextAfter: null })]);
    expect(within(await screen.findByTestId('control-row')).getByText('Accepted')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /No privileged containers/ }));
    expect(await screen.findByText(/Accepted by platform until 2027-03-31/)).toBeTruthy();
    const list = within(screen.getByRole('region', { name: 'Exceptions' }));
    expect(list.getAllByRole('listitem').map((l) => l.textContent)).toEqual([expect.stringContaining('owner is empty'), expect.stringContaining('Expired 2026-01-01'), expect.stringContaining('accepts 1 failing check'), expect.stringMatching(/^Every node .*accepts 3 failing checks/)]);
    expect(complianceCsv(r.frameworks[0], [accepted])).toContain('accepted,container app,2026-12-28T09:59:00Z,Needs the device,platform,2027-03-31');
  });

  test('nothing running, a cut-off report and an old Broker each say so', async () => {
    show([answer('GET /compliance', report({ workloads: { total: 0, evaluated: 0, truncated: false } }))]);
    expect(await screen.findByText('No running workloads')).toBeTruthy();
    expect(screen.queryByText('Passing')).toBeNull();
    cleanup();
    show([answer('GET /compliance', report({ workloads: { total: 9, evaluated: 9, truncated: true } }))]);
    expect(await screen.findByText(/Only the first 9 workloads/)).toBeTruthy();
    cleanup();
    show([]);
    expect(await screen.findByText('Compliance report not available')).toBeTruthy();
  });

  test('the export is all or nothing', async () => {
    const make = vi.fn(() => 'blob:x');
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: make, revokeObjectURL: vi.fn() }));
    show([answer('GET /compliance', report()), answer('GET /compliance/results?framework=cis&limit=200', { items: [result('web', null)], nextAfter: 'shop/Deployment/web' })]);
    fireEvent.click(await screen.findByRole('button', { name: 'Export CSV' }));
    expect(await screen.findByText(/Nothing was exported/)).toBeTruthy();
    expect(make).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  test('CSV rows: gaps, then control per workload; formulas and quotes are safe', () => {
    const csv = complianceCsv(report().frameworks[0], [result('web', '=HYPERLINK("x"),1')]).trimEnd().split('\n');
    expect(csv).toHaveLength(1 + 1 + 3);
    expect(csv[1]).toContain('not assessed');
    expect(csv[4]).toContain(`"'=HYPERLINK(""x""),1"`);
  });
});

describe('Compliance history', () => {
  const day = (d: string, failing: number, unknown: number, brokerVersion = '1.21.0') => ({ day: d, brokerVersion, workloads: { total: 3, evaluated: 3, truncated: false }, summary: { failing, unknown, accepted: 0, passing: 1 } });
  const history = (over: Partial<ComplianceHistory>): ComplianceHistory => ({ framework: 'cis', keptDays: 400, requestedDays: 90, today: '2026-12-28', days: [day('2026-12-25', 4, 1, '1.20.0'), day('2026-12-28', 2, 0)], changes: [{ id: '5.2.2', title: 'No privileged containers', from: { status: 'failing', pass: 1, fail: 2, accepted: 0, unknown: 0 }, to: { status: 'passing', pass: 3, fail: 0, accepted: 0, unknown: 0 } }], ...over });
  const withHistory = (over: Partial<ComplianceHistory>) => show([answer('GET /compliance', report()), answer('GET /compliance/history?framework=cis&days=90', history(over))]);

  test('draws recorded days only, and says what changed and that the Broker was upgraded', async () => {
    withHistory({});
    const box = within(await screen.findByRole('region', { name: 'History' }));
    const days = box.getAllByTestId('day');
    expect(days).toHaveLength(14);
    expect(days.filter((d) => d.dataset.recorded === 'true')).toHaveLength(2);
    expect(box.getByTestId('day-detail').textContent).toMatch(/2026-12-28: 2 failing, 0 unknown/);
    fireEvent.keyDown(box.getByRole('slider'), { key: 'ArrowLeft' });
    expect(box.getByTestId('day-detail').textContent).toBe('2026-12-27: nothing recorded.');
    expect(box.getByText(/1 control changed since 2026-12-25/)).toBeTruthy();
    expect(box.getByText('failing (2)')).toBeTruthy();
    expect(box.getByText(/upgraded from 1.20.0 to 1.21.0/)).toBeTruthy();
  });

  test('off, one day, and a Broker without history', async () => {
    withHistory({ keptDays: 0, days: [], changes: [] });
    expect(await screen.findByText(/History is turned off/)).toBeTruthy();
    cleanup();
    withHistory({ days: [day('2026-12-28', 2, 0)], changes: [] });
    expect(await screen.findByText(/Recorded since 2026-12-28/)).toBeTruthy();
    cleanup();
    show([answer('GET /compliance', report())]);
    await screen.findAllByTestId('control-row');
    expect(screen.queryByRole('region', { name: 'History' })).toBeNull();
  });
});
