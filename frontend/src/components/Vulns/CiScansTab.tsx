import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ChevronRight, ExternalLink, ScanSearch } from 'lucide-react';
import { vulnErrorMessage, type VulnApi } from '../../services/vulnApi';
import type { CiScan, CiScanDetail } from '../../types/ciScans';
import { formatAgo, formatTimestamp, shortDigest } from '../../utils/posture';
import { asUtc } from '../../utils/vulnView';
import { SectionSkeleton } from '../Profile/parts';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { SeverityBadge, VulnErrorState } from './parts';

const GATE = {
  pass: { label: 'Passed', cls: 'text-hubble-success border-hubble-success/40' },
  fail: { label: 'Failed', cls: 'text-severity-critical border-severity-critical/40' },
  unknown: { label: 'Unknown', cls: 'text-tertiary border-dashed border-hubble-border-strong' },
} as const;

/** Only http(s) links are rendered, whatever the Broker sent. */
const webUrl = (u: string | null) => (u && /^https?:\/\//i.test(u) ? u : null);

/** What the counts leave out; none of it may read as clean. */
function caveats(s: CiScan): string[] {
  const out: string[] = [];
  if (s.distroUnknown) out.push('Operating system packages were not checked');
  if (s.distroEol) out.push(`${s.distro ?? 'The distribution'} is end of life: newer vulnerabilities are not reported`);
  if (s.ignored > 0) out.push(`${s.ignored} hidden by ignore rules`);
  if (s.notFixed > 0) out.push(`${s.notFixed} without a fix left out`);
  return out;
}

const COUNTS = [
  ['critical', 'C', 'text-severity-critical'],
  ['high', 'H', 'text-severity-high'],
  ['unknown', '?', 'text-tertiary'],
  ['medium', 'M', 'text-severity-medium'],
  ['low', 'L', 'text-secondary'],
] as const;

function Counts({ scan }: { scan: CiScan }) {
  const notes = caveats(scan);
  return (
    <div>
      <div className="flex flex-wrap gap-x-2 font-mono text-xs">
        {COUNTS.map(([key, letter, cls]) => (
          <span key={key} title={`${scan[key]} ${key}`} className={scan[key] > 0 ? cls : 'text-tertiary'}>
            <span aria-hidden="true">{letter} {scan[key]}</span>
            <span className="sr-only">{scan[key]} {key}</span>
          </span>
        ))}
        {scan.kev > 0 && <span className="text-severity-critical">{scan.kev} known exploited</span>}
      </div>
      {notes.map((n) => <p key={n} className="text-[11px] text-severity-medium">{n}</p>)}
    </div>
  );
}

function Deployed({ n }: { n: number | null }) {
  if (n === null) return <span className="text-tertiary" title="The scan has no digest, so it cannot be matched to what runs">Not known</span>;
  if (n === 0) return <span className="text-secondary">Not running</span>;
  return <span className="text-primary">Running in {n} container{n === 1 ? '' : 's'}</span>;
}

function Findings({ id, api }: { id: number; api: VulnApi }) {
  const [detail, setDetail] = useState<CiScanDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    const abort = new AbortController();
    api.getCiScan(id, abort.signal).then(
      (d) => !abort.signal.aborted && setDetail(d),
      (e) => !abort.signal.aborted && setError(e),
    );
    return () => abort.abort();
  }, [api, id]);
  if (error) return <p role="alert" className="px-4 py-3 text-xs text-severity-critical">{vulnErrorMessage(error)}</p>;
  if (!detail) return <SectionSkeleton rows={2} />;
  if (detail.findings.length === 0) return <p className="px-4 py-3 text-xs text-secondary">{detail.distroUnknown || detail.distroEol ? 'The scan reported no findings, but not everything was checked.' : 'The scan reported no findings.'}</p>;
  return (
    <div className="max-h-96 overflow-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="text-left text-tertiary">
            {['Severity', 'Vulnerability', 'Package', 'Installed', 'Fixed in'].map((h) => <th key={h} scope="col" className="px-4 py-1.5 font-medium">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {detail.findings.map((f, i) => {
            const url = webUrl(f.url);
            return (
              <tr key={`${i}-${f.id}`} className="border-t border-hubble-border/50">
                <td className="px-4 py-1.5"><SeverityBadge severity={f.severity} /></td>
                <td className="px-4 py-1.5 font-mono">
                  {url ? <a href={url} target="_blank" rel="noopener noreferrer" className="text-hubble-accent hover:underline">{f.id}</a> : f.id}
                  {f.kev && <span className="ml-2 font-sans text-severity-critical">known exploited</span>}
                </td>
                <td className="px-4 py-1.5 font-mono break-all">{f.package}</td>
                <td className="px-4 py-1.5 font-mono break-all">{f.version ?? '-'}</td>
                <td className="px-4 py-1.5 font-mono break-all">{f.fixedVersions.join(', ') || 'No fix'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {detail.findingsOmitted > 0 && <p className="px-4 py-2 text-[11px] text-tertiary">{detail.findingsOmitted} more, less severe, are counted but not stored.</p>}
    </div>
  );
}

/**
 * Images → CI scans: what pipelines found before deploying
 * (`images scan --record`). A record, in its own list: these findings have no
 * tier and are in no other count on this page.
 */
export function CiScansTab({ refreshTick, api }: { refreshTick?: number; api: VulnApi }) {
  const [items, setItems] = useState<CiScan[]>([]);
  const [next, setNext] = useState<number | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [open, setOpen] = useState<number | null>(null);
  const seq = useRef(0);

  const load = useCallback(async (before?: number) => {
    const id = ++seq.current;
    setLoading(true);
    try {
      const p = await api.listCiScans({ before });
      if (id !== seq.current) return;
      setItems((prev) => (before === undefined ? p.items : [...prev, ...p.items]));
      setNext(p.nextBefore);
      setEnabled(p.enabled);
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e);
    } finally {
      if (id === seq.current) setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and on Refresh
    void load();
    return () => {
      seq.current += 1;
    };
  }, [load, refreshTick]);

  if (error && items.length === 0) return <VulnErrorState error={error} onRetry={() => void load()} />;
  if (loading && items.length === 0) return <SectionSkeleton rows={4} />;
  if (items.length === 0) {
    return (
      <EmptyState
        icon={ScanSearch}
        title={enabled ? 'No CI scans recorded' : 'CI scans are not enabled'}
        description={enabled
          ? 'Add --record to "kubectl kguardian images scan" in a pipeline to list its scans here.'
          : 'Set broker.ciScans.enabled=true in the chart and add a ci key to the broker auth Secret. Pipelines can then record their image scans here.'}
      />
    );
  }
  return (
    <section aria-label="CI scans" className="rounded-surface border border-hubble-border bg-hubble-card overflow-hidden">
      <p className="px-4 py-2.5 border-b border-hubble-border text-xs text-tertiary">
        Results as pipelines reported them, newest first. They have no tier and count nowhere else: for an image that runs, see Images.
      </p>
      {!enabled && <p className="px-4 py-2 border-b border-hubble-border text-xs text-severity-medium">Recording is off now. These scans are from before.</p>}
      {Boolean(error) && <p role="alert" className="px-4 py-2 border-b border-hubble-border text-xs text-severity-critical">Could not refresh: {vulnErrorMessage(error)}</p>}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-tertiary">
              {['Image', 'Gate', 'Findings', 'In the cluster', 'Scanned'].map((h) => <th key={h} scope="col" className="px-4 py-2 font-medium">{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {items.map((s) => {
              const run = webUrl(s.runUrl);
              const gate = s.gate && GATE[s.gate];
              const at = asUtc(s.receivedAt);
              return (
                <Fragment key={s.id}>
                  <tr data-testid="ci-scan-row" className="border-t border-hubble-border align-top">
                    <td className="px-4 py-2">
                      <button type="button" aria-expanded={open === s.id} onClick={() => setOpen(open === s.id ? null : s.id)} className="flex items-start gap-1 text-left font-mono text-xs text-primary break-all">
                        <ChevronRight className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${open === s.id ? 'rotate-90' : ''}`} aria-hidden="true" />
                        {s.image}
                      </button>
                      <div className="pl-[18px] text-[11px] text-tertiary">
                        {s.digest && <span className="font-mono" title={s.digest}>{shortDigest(s.digest)}</span>} {s.platform}
                      </div>
                    </td>
                    <td className="px-4 py-2 whitespace-nowrap text-xs">
                      {gate ? <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${gate.cls}`}>{gate.label}</span> : <span className="text-tertiary">No gate</span>}
                      {s.failOn && <div className="mt-1 text-[11px] text-tertiary">fails on {s.failOn}</div>}
                    </td>
                    <td className="px-4 py-2"><Counts scan={s} /></td>
                    <td className="px-4 py-2 text-xs whitespace-nowrap"><Deployed n={s.runningContainers} /></td>
                    <td className="px-4 py-2 text-xs">
                      <span title={formatTimestamp(at)} className="text-secondary whitespace-nowrap">{formatAgo(at)}</span>
                      <div className="text-[11px] text-tertiary">
                        {run ? <a href={run} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-hubble-accent hover:underline">{s.runRef ?? 'pipeline'} <ExternalLink className="h-3 w-3" aria-hidden="true" /></a> : s.runRef}
                        {s.runCommit && <span className="ml-1 font-mono">{s.runCommit.slice(0, 8)}</span>}
                      </div>
                    </td>
                  </tr>
                  {open === s.id && <tr><td colSpan={5} className="bg-hubble-darker/40 p-0"><Findings id={s.id} api={api} /></td></tr>}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {next !== null && <div className="border-t border-hubble-border px-4 py-2"><Button variant="secondary" size="sm" disabled={loading} onClick={() => void load(next)}>Load more</Button></div>}
    </section>
  );
}
