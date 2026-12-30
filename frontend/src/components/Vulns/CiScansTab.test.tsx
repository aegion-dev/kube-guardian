// @vitest-environment jsdom
import { afterEach, describe, expect, test } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { ImagesView } from '../ImagesView';
import { replayVulnApi } from '../../fixtures/vulns';
import { answer } from '../../fixtures/replay';
import type { CiScan, CiScanDetail, CiScanPage } from '../../types/ciScans';

afterEach(cleanup);

const noop = () => {};
const scan = (over: Partial<CiScan> = {}): CiScan => ({
  id: 7, receivedAt: '2026-12-28T10:00:00', image: 'ghcr.io/example/checkout:4.2.0', repository: 'ghcr.io/example/checkout',
  digest: `sha256:${'a'.repeat(64)}`, platform: 'linux/amd64', distro: 'alpine 3.20', distroEol: false, distroUnknown: false,
  scanner: 'grype', scannerVersion: '0.124.0', databaseBuilt: null, ignored: 0, notFixed: 0, failOn: 'high', gate: 'fail',
  runUrl: 'https://ci.example.com/run/1', runRef: 'main', runCommit: 'abcdef0123456', critical: 1, high: 2, medium: 0, low: 0,
  none: 0, unknown: 0, kev: 1, runningContainers: 0, ...over,
});
const page = (items: CiScan[], over: Partial<CiScanPage> = {}): CiScanPage => ({ enabled: true, items, nextBefore: null, ...over });
const detail = (s: CiScan, over: Partial<CiScanDetail> = {}): CiScanDetail => ({ ...s, findings: [], findingsOmitted: 0, ...over });
const show = (...extra: ReturnType<typeof answer>[]) =>
  render(<ImagesView namespace="payments" allNamespaces tab="ci" onParamsChange={noop} onOpenWorkload={noop} onShowOnMap={noop} onAskAI={noop} api={replayVulnApi(extra).api} />);

describe('Images → CI scans', () => {
  test('a row shows the gate, the counts, the pipeline and whether the digest runs; never a tier', async () => {
    show(answer('GET /ci/scans', page([scan(), scan({ id: 6, runningContainers: 2, gate: 'pass' }), scan({ id: 5, digest: null, runningContainers: null, gate: null, failOn: null })])));
    const rows = await screen.findAllByTestId('ci-scan-row');
    expect(rows).toHaveLength(3);
    expect(within(rows[0]).getByText('Failed')).toBeTruthy();
    expect(within(rows[0]).getByText('1 critical')).toBeTruthy();
    expect(within(rows[0]).getByText('1 known exploited')).toBeTruthy();
    expect(within(rows[0]).getByText('Not running')).toBeTruthy();
    expect(within(rows[0]).getByRole('link').getAttribute('href')).toBe('https://ci.example.com/run/1');
    expect(within(rows[1]).getByText('Running in 2 containers')).toBeTruthy();
    expect(within(rows[2]).getByText('No gate')).toBeTruthy();
    expect(within(rows[2]).getByText('Not known')).toBeTruthy();
    for (const r of rows) expect(r.textContent).not.toMatch(/P0|P1|Tier/);
  });

  test('what was not checked is said on the row and where findings would be', async () => {
    const s = scan({ critical: 0, high: 0, kev: 0, gate: 'unknown', distroUnknown: true, ignored: 3, notFixed: 4 });
    show(answer('GET /ci/scans', page([s])), answer('GET /ci/scans/7', detail(s)));
    expect(await screen.findByText('Operating system packages were not checked')).toBeTruthy();
    expect(screen.getByText('3 hidden by ignore rules')).toBeTruthy();
    expect(screen.getByText('4 without a fix left out')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /checkout/ }));
    expect(await screen.findByText(/not everything was checked/)).toBeTruthy();
  });

  test('a row opens to its findings; a link that is not http is text', async () => {
    const f = { id: 'CVE-2099-1', aliases: [], severity: 'CRITICAL' as const, score: 9.8, kev: true, epss: null, package: 'openssl', version: '3.0.0', type: 'apk', fixedVersions: ['3.0.1'], url: 'https://example.com/a' };
    show(answer('GET /ci/scans', page([scan({ runUrl: 'javascript:alert(1)' })])), answer('GET /ci/scans/7', detail(scan(), { findings: [f, { ...f, id: 'CVE-2099-2', url: 'javascript:alert(1)', fixedVersions: [] }], findingsOmitted: 12 })));
    fireEvent.click(await screen.findByRole('button', { name: /checkout/ }));
    expect((await screen.findByRole('link', { name: 'CVE-2099-1' })).getAttribute('href')).toBe('https://example.com/a');
    expect(screen.getAllByRole('link')).toHaveLength(1);
    expect(screen.getByText('No fix')).toBeTruthy();
    expect(screen.getByText(/12 more/)).toBeTruthy();
  });

  test('pages older scans in, and an empty list says why', async () => {
    show(answer('GET /ci/scans', page([scan()], { nextBefore: 7 })), answer('GET /ci/scans?before=7', page([scan({ id: 3 })])));
    fireEvent.click(await screen.findByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(screen.getAllByTestId('ci-scan-row')).toHaveLength(2));
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull();
    cleanup();
    show(answer('GET /ci/scans', page([], { enabled: false })));
    expect(await screen.findByText('CI scans are not enabled')).toBeTruthy();
    cleanup();
    show(answer('GET /ci/scans', page([])));
    expect(await screen.findByText('No CI scans recorded')).toBeTruthy();
    cleanup();
    show();
    expect(await screen.findByText(/does not record CI scans/)).toBeTruthy();
  });
});
