// @vitest-environment jsdom
import { afterEach, describe, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { ComplianceView } from './ComplianceView';
import { replayVulnApi } from '../fixtures/vulns';
import { answer } from '../fixtures/replay';
import { complianceCsv } from '../utils/complianceCsv';
import type { ComplianceControl, ComplianceReport, ComplianceResult } from '../types/compliance';

afterEach(cleanup);

const control = (over: Partial<ComplianceControl>): ComplianceControl => ({ id: '5.2.2', title: 'No privileged containers', note: null, checks: ['privileged'], status: 'failing', pass: 1, fail: 1, unknown: 1, ...over });
const report = (over: Partial<ComplianceReport> = {}): ComplianceReport => ({
  generatedAt: '2026-12-28T10:00:00Z', namespace: null, disclaimer: 'It is not a statement of compliance.',
  workloads: { total: 3, evaluated: 2, truncated: false }, oldestEvidenceAt: '2026-12-28T09:00:00Z',
  checks: [{ id: 'privileged', title: 'No privileged container', pass: 1, fail: 1, unknown: 1 }],
  frameworks: [{
    id: 'cis', name: 'CIS v1.12', reference: 'https://example.com', summary: { passing: 1, failing: 1, unknown: 1, notAssessed: 1 },
    controls: [control({ id: '5.6.4', title: 'Default namespace', status: 'passing', pass: 3, fail: 0, unknown: 0 }), control({ id: '5.1.6', title: 'Tokens', status: 'unknown', fail: 0 }), control({})],
    notAssessed: [{ id: '5.3.2', title: 'NetworkPolicies', reason: 'Not read.' }],
  }],
  ...over,
});
const result = (name: string, evidence: string | null): ComplianceResult => ({ namespace: 'shop', kind: 'Deployment', name, computedAt: '2026-12-28T09:59:00Z', results: [{ check: 'privileged', status: 'fail', evidence }] });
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
