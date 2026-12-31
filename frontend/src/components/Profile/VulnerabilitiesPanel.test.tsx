// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { VulnerabilitiesPanel } from './VulnerabilitiesPanel';
import type { ImagesDimension, ImageVulnState, ProfileVulnerabilities } from '../../types/profile';

afterEach(cleanup);

const digest = (c: string) => `sha256:${c.repeat(64)}`;

const image = (o: Partial<ImageVulnState>): ImageVulnState => ({
  container: 'app',
  digest: digest('a'),
  state: 'scanned',
  sources: ['grype'],
  scannedAt: '2026-12-28T01:00:00Z',
  counts: { p0: 0, p1: 0, p2: 0, background: 0, p0Fixable: 0, p1Fixable: 0 },
  top: [],
  ...o,
});

const dim = (vulnerabilities: ProfileVulnerabilities | null, code = 'vulnerabilities', message = 'm'): ImagesDimension => ({
  status: 'unknown',
  coverage: { level: 'partial', fraction: null, observedSince: null, note: '' },
  reasons: [{ code, message }],
  runningWindowSeconds: 900,
  containers: [],
  truncated: false,
  vulnerabilities,
  supplyChain: null,
});

describe('VulnerabilitiesPanel', () => {
  it('shows tier counts, the worst ids and how many are left', () => {
    render(<VulnerabilitiesPanel dim={dim({
      status: 'complete',
      counts: null,
      images: [image({
        counts: { p0: 1, p1: 7, p2: 40, background: 3, p0Fixable: 1, p1Fixable: 0 },
        top: [{ id: 'CVE-2026-1', tier: 'P0', severity: 'HIGH', packages: ['openssl'], kev: true, epss: 0.4, fixable: true }],
      })],
    })} />);
    expect(screen.getByText('1 P0, 7 P1, 40 P2, 3 background')).toBeTruthy();
    expect(screen.getByText('CVE-2026-1')).toBeTruthy();
    expect(screen.getByText('openssl; known exploited; fix available')).toBeTruthy();
    expect(screen.getByText('and 7 more P0 or P1')).toBeTruthy();
  });

  it('never shows an unscanned image as zero', () => {
    render(<VulnerabilitiesPanel dim={dim({
      status: 'partial',
      counts: null,
      images: [image({}), image({ container: 'sidecar', digest: digest('b'), state: 'not_scanned', counts: null, scannedAt: null, sources: [] })],
    })} />);
    const rows = screen.getAllByTestId('image-vulns');
    expect(rows[0].textContent).toContain('0 P0');
    expect(rows[1].textContent).toContain('Not scanned. Its vulnerabilities are unknown, not zero.');
    expect(rows[1].textContent).not.toContain('0 P0');
  });

  it.each([
    ['stale', /more than 30 days old/],
    ['os_unsupported', /past its end of life/],
    ['tag_match', /another build/],
    ['platform_unknown', /several platforms/],
    ['partial_sbom', /may be incomplete for this image/],
    ['unverified_sbom', /nobody verified/],
    ['something_new', /Not a current scan/],
  ])('says why a %s report cannot vouch for the image', (state, text) => {
    render(<VulnerabilitiesPanel dim={dim({ status: 'partial', counts: null, images: [image({ state })] })} />);
    expect(screen.getByText(text)).toBeTruthy();
  });

  it('says how many packages could not be looked up', () => {
    render(<VulnerabilitiesPanel dim={dim({ status: 'complete', counts: null, images: [image({ notCompared: 1 }), image({ container: 'b', notCompared: 0 }), image({ container: 'c' })] })} />);
    expect(screen.getAllByText(/could not be looked up/)).toHaveLength(1);
    expect(screen.getByText(/1 package could not be looked up/)).toBeTruthy();
  });

  it('tells a failed read from no source', () => {
    const { unmount } = render(<VulnerabilitiesPanel dim={dim(null, 'vulnerabilities_unread', 'the query exceeded its 5000 ms bound')} />);
    expect(screen.getByText('the query exceeded its 5000 ms bound')).toBeTruthy();
    unmount();
    render(<VulnerabilitiesPanel dim={dim(null, 'vulnerabilities_not_configured')} />);
    expect(screen.getByText('Vulnerability data not configured')).toBeTruthy();
  });
});
