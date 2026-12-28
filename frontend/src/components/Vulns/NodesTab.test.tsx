// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { ImagesView } from '../ImagesView';
import { replayVulnApi } from '../../fixtures/vulns';
import { answer } from '../../fixtures/replay';
import type { NodeFinding, NodePackages } from '../../types/nodePackages';

afterEach(cleanup);

const noop = () => {};
const node = (over: Partial<NodePackages> = {}): NodePackages => ({
  name: 'node-1', os: { id: 'debian', version: '12', name: 'Debian GNU/Linux 12' }, kernel: '6.1.0', complete: true, reason: '',
  updatedAt: '2026-12-28T10:00:00Z', stale: false, packages: 90, notCompared: 0,
  counts: { critical: 0, high: 2, medium: 1, low: 0, unknown: 0, kev: 0, urgent: 1 }, matchedAt: null, dbBuilt: null, ...over,
});
const finding = (over: Partial<NodeFinding> = {}): NodeFinding => ({ id: 'CVE-1', package: 'kubelet', version: 'v1.30.1', fixedVersion: '1.30.3', severity: 'high', kev: false, epss: null, url: 'https://example.com/1', urgent: true, ...over });
const show = (...extra: ReturnType<typeof answer>[]) =>
  render(<ImagesView namespace="payments" allNamespaces tab="nodes" onParamsChange={noop} onOpenWorkload={noop} onShowOnMap={noop} onAskAI={noop} api={replayVulnApi(extra).api} />);

test('a node that was not compared is unknown, never zero, and sorts above a clean one', async () => {
  const clean = node({ name: 'a-clean', counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, kev: 0, urgent: 0 } });
  const waiting = node({ name: 'waiting', counts: null, complete: false, reason: 'no package database' });
  show(answer('GET /node/packages', { nodes: [clean, waiting, node({ name: 'bad', notCompared: 35, newerKernel: '6.1.0-28' })] }));
  const rows = await screen.findAllByTestId('node-row');
  expect(rows.map((r) => within(r).getByRole('button').textContent)).toEqual(['bad', 'waiting', 'a-clean']);
  expect(within(rows[1]).getByText('Unknown')).toBeTruthy();
  expect(within(rows[1]).getByText('Not compared yet')).toBeTruthy();
  expect(within(rows[1]).getByText('no package database')).toBeTruthy();
  expect(within(rows[0]).getByText(/^Kernel 6\.1\.0-28 is installed but not running/)).toBeTruthy();
  expect(within(rows[1]).queryByText(/not running/)).toBeNull();
  expect(within(rows[0]).getByText('35 of 90 packages could not be compared')).toBeTruthy();
});

test('a node opens to what is urgent, and to everything on request', async () => {
  const n = node({ notCompared: 1 });
  const findings = [finding(), finding({ id: 'CVE-2', fixedVersion: '', urgent: false, url: 'javascript:alert(1)' })];
  show(answer('GET /node/packages', { nodes: [n] }), answer('GET /node/packages/node-1', { ...n, findings, totalFindings: 3, notComparedPackages: ['kernel 6.1.0'] }));
  fireEvent.click(within(await screen.findByTestId('node-row')).getByRole('button'));
  expect(await screen.findAllByTestId('node-finding')).toHaveLength(1);
  expect(screen.getByRole('link', { name: 'CVE-1' })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'All 2' }));
  expect(screen.getAllByTestId('node-finding')).toHaveLength(2);
  expect(screen.queryByRole('link', { name: 'CVE-2' })).toBeNull();
  expect(screen.getByText('No fix')).toBeTruthy();
  expect(screen.getByText(/1 more, less urgent/)).toBeTruthy();
  expect(screen.getByText(/kernel 6\.1\.0/, { selector: 'p' })).toBeTruthy();
});

test('no reports and an older Broker each say what to do', async () => {
  show(answer('GET /node/packages', { nodes: [] }));
  expect(await screen.findByText(/nodeCatalog\.nodePackages=true/)).toBeTruthy();
  cleanup();
  show(answer('GET /node/packages', { error: 'not found' }, 404));
  expect(await screen.findByText('Node packages not available')).toBeTruthy();
});
