import { Bug } from 'lucide-react';
import type { ImagesDimension, ImageVulnState } from '../../types/profile';
import { formatAgo, formatTimestamp, shortDigest } from '../../utils/posture';
import { EmptyState } from '../ui/EmptyState';
import { TierBadge } from '../Vulns/parts';
import { Panel } from './parts';

/** Why a report cannot vouch for the image; null when it can. */
function caveatOf(state: string): string | null {
  switch (state) {
    case 'scanned':
      return null;
    case 'stale':
      return 'The last scan, or the vulnerability database it used, is more than 30 days old, so newer vulnerabilities are missing.';
    case 'os_unsupported':
      return "The image's operating system release is past its end of life. Nobody writes advisories for it any more, so newer vulnerabilities are missing.";
    case 'platform_unknown':
      return 'This image has several platforms, and the scan may not cover the one running here.';
    case 'partial_sbom':
      return 'Matched from a package list that may be incomplete for this image, so vulnerabilities may be missing.';
    case 'unverified_sbom':
      return "Matched from the publisher's own SBOM, which nobody verified, so vulnerabilities may be missing.";
    case 'tag_match':
      return 'Matched by repository and tag, so the report may describe another build.';
    default:
      return 'Not a current scan of this image.';
  }
}

function ImageRow({ i }: { i: ImageVulnState }) {
  const caveat = i.counts ? caveatOf(i.state) : null;
  const rest = i.counts ? i.counts.p0 + i.counts.p1 - i.top.length : 0;
  return (
    <li className="px-4 py-3 text-xs space-y-1.5" data-testid="image-vulns">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <span className="min-w-0 [overflow-wrap:anywhere]">
          <span className="text-primary font-medium">{i.container}</span>{' '}
          <span className="font-mono text-tertiary" title={i.digest}>{shortDigest(i.digest)}</span>
        </span>
        {i.scannedAt && (
          <span className="text-tertiary" title={formatTimestamp(i.scannedAt)}>
            {i.sources.join(', ')}, scanned {formatAgo(i.scannedAt)}
          </span>
        )}
      </div>
      {i.counts ? (
        <p className="text-secondary tabular-nums">
          {i.counts.p0} P0, {i.counts.p1} P1, {i.counts.p2} P2, {i.counts.background} background
        </p>
      ) : (
        <p className="text-secondary">Not scanned. Its vulnerabilities are unknown, not zero.</p>
      )}
      {caveat && <p className="text-severity-medium">{caveat}</p>}
      {!!i.notCompared && (
        <p className="text-tertiary">
          {i.notCompared} {i.notCompared === 1 ? 'package' : 'packages'} could not be looked up, so {i.notCompared === 1 ? 'its' : 'their'} vulnerabilities are unknown. The image page names {i.notCompared === 1 ? 'it' : 'them'}.
        </p>
      )}
      {i.top.length > 0 && (
        <ul className="space-y-1">
          {i.top.map((v) => (
            <li key={v.id} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <TierBadge tier={v.tier} />
              <span className="font-mono text-primary">{v.id}</span>
              <span className="min-w-0 text-tertiary [overflow-wrap:anywhere]">
                {[v.packages.join(', '), v.kev ? 'known exploited' : '', v.fixable ? 'fix available' : 'no fix']
                  .filter(Boolean)
                  .join('; ')}
              </span>
            </li>
          ))}
          {rest > 0 && <li className="text-tertiary">and {rest} more P0 or P1</li>}
        </ul>
      )}
    </li>
  );
}

/** The running images' vulnerabilities by risk tier (contract v1.13). */
export function VulnerabilitiesPanel({ dim }: { dim: ImagesDimension }) {
  const v = dim.vulnerabilities;
  const why = dim.reasons.find((r) => r.code === 'vulnerabilities_unread' || r.code === 'no_running_images');
  return (
    <Panel
      icon={Bug}
      title="Vulnerabilities"
      hint={v ? "Tiers use this workload's own package use and exposure. A P0 makes Images a risk, a P1 a warning." : undefined}
    >
      {v ? (
        <ul className="divide-y divide-hubble-border">
          {v.images.map((i) => <ImageRow key={`${i.container}-${i.digest}`} i={i} />)}
        </ul>
      ) : why ? (
        <EmptyState icon={Bug} compact title="Vulnerabilities not known" description={why.message} />
      ) : (
        <EmptyState
          icon={Bug}
          compact
          title="Vulnerability data not configured"
          description="No vulnerability source is connected, so these images are inventoried but not scanned. This is not the same as zero vulnerabilities."
        />
      )}
    </Panel>
  );
}
