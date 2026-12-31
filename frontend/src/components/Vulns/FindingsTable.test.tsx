// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { FindingsTable, ReportList } from './FindingsTable';
import { vulnCapture } from '../../fixtures/vulns';
import type { ImageVulnsPage } from '../../types/vulns';

afterEach(cleanup);

// Captured: busybox is Background (covered for 24 h, never run), from a real Broker.
const checkout = vulnCapture<ImageVulnsPage>('image-checkout-vulnerabilities').body;

test('a Background finding shows the caveat as text, with its covered window', () => {
  render(<FindingsTable items={checkout.items} onOpenCve={() => {}} />);
  expect(screen.getByTestId('background-caveat').textContent).toBe('Background: installed, not seen running over the covered window (1d). Not proof it is unreachable.');
});

test('no Background finding, no caveat', () => {
  render(<FindingsTable items={checkout.items.filter((f) => f.tier !== 'Background')} onOpenCve={() => {}} />);
  expect(screen.queryByTestId('background-caveat')).toBeNull();
});

test('a report says when the distribution has ended and which packages it could not look up', () => {
  const [r] = checkout.reports;
  render(<ReportList reports={[
    { ...r, osFamily: 'debian', osName: '9.12', osEosl: true, notCompared: { total: 3, packages: [{ name: 'libavif', version: '1.4.2', why: 'no_advisories' }, { name: 'app', version: 'UNKNOWN', why: 'no_version' }] } },
    { ...r, source: 'trivy-operator', osEosl: false, notCompared: null },
    { ...r, source: 'ci', osEosl: false, notCompared: { total: 0 } },
  ]} />);
  const [ended, ...others] = screen.getAllByTestId('vuln-report');
  expect(ended.textContent).toContain('debian 9.12 is past its end of life.');
  expect(ended.textContent).toContain('3 packages could not be looked up.');
  expect(ended.textContent).toContain('libavif 1.4.2: the vulnerability database has nothing for this kind of package');
  expect(ended.textContent).toContain('app: the package list gives no version');
  expect(ended.textContent).toContain('and 1 more');
  for (const o of others) expect(o.textContent).not.toMatch(/looked up|end of life/);
});
