import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ChevronRight, Server } from 'lucide-react';
import { vulnErrorMessage, type VulnApi } from '../../services/vulnApi';
import type { NodePackageDetail, NodePackages, NodeVulnCounts } from '../../types/nodePackages';
import type { VulnSeverity } from '../../types/vulns';
import { formatAgo, formatTimestamp } from '../../utils/posture';
import { SectionSkeleton } from '../Profile/parts';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { SeverityBadge, VulnErrorState } from './parts';

const COUNTS = [
  ['critical', 'C', 'text-severity-critical'],
  ['high', 'H', 'text-severity-high'],
  ['unknown', '?', 'text-tertiary'],
  ['medium', 'M', 'text-severity-medium'],
  ['low', 'L', 'text-secondary'],
] as const;

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

/** What keeps the counts from being the whole picture. */
function caveats(n: NodePackages): string[] {
  const out: string[] = [];
  if (n.stale) out.push('Has not reported for over 13 hours');
  if (!n.complete) out.push(n.reason || 'Some packages may be missing');
  if (n.newerKernel) out.push(`Kernel ${n.newerKernel} is installed but not running. Its fixes apply after a restart.`);
  if (n.notCompared > 0) out.push(`${n.notCompared} of ${plural(n.packages, 'package')} could not be compared`);
  return out;
}

function Counts({ counts }: { counts: NodeVulnCounts | null }) {
  if (!counts) return <span className="text-xs text-tertiary">Not compared yet</span>;
  return (
    <div className="flex flex-wrap gap-x-2 font-mono text-xs">
      {COUNTS.map(([key, letter, cls]) => (
        <span key={key} title={`${counts[key]} ${key}`} className={counts[key] > 0 ? cls : 'text-tertiary'}>
          <span aria-hidden="true">{letter} {counts[key]}</span>
          <span className="sr-only">{counts[key]} {key}</span>
        </span>
      ))}
      {counts.kev > 0 && <span className="font-sans text-severity-critical">{counts.kev} known exploited</span>}
    </div>
  );
}

function Detail({ name, api }: { name: string; api: VulnApi }) {
  const [detail, setDetail] = useState<NodePackageDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [all, setAll] = useState(false);
  useEffect(() => {
    const abort = new AbortController();
    api.getNodePackages(name, abort.signal).then(
      (d) => !abort.signal.aborted && setDetail(d),
      (e) => !abort.signal.aborted && setError(e),
    );
    return () => abort.abort();
  }, [api, name]);
  if (error) return <p role="alert" className="px-4 py-3 text-xs text-severity-critical">{vulnErrorMessage(error)}</p>;
  if (!detail) return <SectionSkeleton rows={2} />;
  const urgent = detail.findings.filter((f) => f.urgent);
  // The rest is mostly noise, but never hidden when nothing is urgent.
  const shown = all || urgent.length === 0 ? detail.findings : urgent;
  return (
    <div className="space-y-2 py-3">
      {!detail.counts && <p className="px-4 text-xs text-secondary">These packages were not compared with the vulnerability database yet. That needs supplychain.grype.enabled=true in the chart.</p>}
      {detail.counts && detail.findings.length === 0 && <p className="px-4 text-xs text-secondary">No known vulnerability in the packages that were compared.</p>}
      {urgent.length > 0 && urgent.length < detail.findings.length && (
        <div className="flex gap-2 px-4" role="group" aria-label="Vulnerabilities shown">
          <Button size="sm" variant={all ? 'secondary' : 'primary'} aria-pressed={!all} onClick={() => setAll(false)}>{urgent.length} urgent</Button>
          <Button size="sm" variant={all ? 'primary' : 'secondary'} aria-pressed={all} onClick={() => setAll(true)}>All {detail.findings.length}</Button>
        </div>
      )}
      {shown.length > 0 && (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-tertiary">
                {['Severity', 'Vulnerability', 'Package', 'Installed', 'Fixed in'].map((h) => <th key={h} scope="col" className="px-4 py-1.5 font-medium">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {shown.map((f) => (
                <tr key={`${f.id}/${f.package}/${f.version}`} data-testid="node-finding" className="border-t border-hubble-border/50">
                  <td className="px-4 py-1.5"><SeverityBadge severity={f.severity.toUpperCase() as VulnSeverity} /></td>
                  <td className="px-4 py-1.5 font-mono">
                    {f.url.startsWith('https://') ? <a href={f.url} target="_blank" rel="noopener noreferrer" className="text-accent-fg hover:underline">{f.id}</a> : f.id}
                    {f.kev && <span className="ml-2 font-sans text-severity-critical">known exploited</span>}
                  </td>
                  <td className="px-4 py-1.5 font-mono break-all">{f.package}</td>
                  <td className="px-4 py-1.5 font-mono break-all">{f.version}</td>
                  <td className="px-4 py-1.5 font-mono break-all">{f.fixedVersion || 'No fix'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {detail.totalFindings > detail.findings.length && <p className="px-4 text-[11px] text-tertiary">{detail.totalFindings - detail.findings.length} more, less urgent, are counted but not listed.</p>}
      {detail.notComparedPackages.length > 0 && (
        <details className="px-4 text-xs text-secondary">
          <summary className="cursor-pointer">{plural(detail.notCompared, 'package')} could not be compared</summary>
          <p className="mt-1 text-tertiary">The advisories have no exact name for these, so nothing is known about them.</p>
          <p className="mt-1 font-mono [overflow-wrap:anywhere]">{detail.notComparedPackages.join(', ')}{detail.notCompared > detail.notComparedPackages.length && ' and more'}</p>
        </details>
      )}
    </div>
  );
}

/**
 * Images → Nodes: known vulnerabilities in the nodes' own software. Not part
 * of any other count on this page.
 */
export function NodesTab({ refreshTick, api }: { refreshTick?: number; api: VulnApi }) {
  const [nodes, setNodes] = useState<NodePackages[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [open, setOpen] = useState<string | null>(null);
  const seq = useRef(0);
  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const p = await api.listNodePackages();
      if (id !== seq.current) return;
      setNodes(p.nodes);
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e);
    }
  }, [api]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and on Refresh
    void load();
    return () => {
      seq.current += 1;
    };
  }, [load, refreshTick]);

  if (!nodes) return error ? <VulnErrorState error={error} unsupportedTitle="Node packages not available" onRetry={() => void load()} /> : <SectionSkeleton rows={4} />;
  if (nodes.length === 0) {
    return <EmptyState icon={Server} title="No node has reported its packages" description="Set nodeCatalog.enabled=true and nodeCatalog.nodePackages=true in the chart to list what is installed on the nodes." />;
  }
  // A node nothing is known about is not a clean one, so it comes before those.
  const rank = (n: NodePackages) => (n.counts?.urgent == null ? 0.5 : n.counts.urgent);
  const rows = [...nodes].sort((a, b) => rank(b) - rank(a) || a.name.localeCompare(b.name));
  return (
    <section aria-label="Nodes" className="rounded-surface border border-hubble-border bg-hubble-card overflow-hidden">
      <p className="px-4 py-2.5 border-b border-hubble-border text-xs text-tertiary">
        The nodes' own software: operating system, container runtime and kubelet. Not counted anywhere else on this page.
      </p>
      {Boolean(error) && <p role="alert" className="px-4 py-2 border-b border-hubble-border text-xs text-severity-critical">Could not refresh: {vulnErrorMessage(error)}</p>}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-tertiary">
              <th scope="col" className="px-4 py-2 font-medium">Node</th>
              <th scope="col" className="px-4 py-2 font-medium" title="Used in attacks or likely to be, critical, or high with a fix">Urgent</th>
              {['Vulnerabilities', 'Packages', 'Reported'].map((h) => <th key={h} scope="col" className="px-4 py-2 font-medium">{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((n) => (
              <Fragment key={n.name}>
                <tr data-testid="node-row" className="border-t border-hubble-border align-top">
                  <td className="px-4 py-2">
                    <button type="button" aria-expanded={open === n.name} onClick={() => setOpen(open === n.name ? null : n.name)} className="flex items-start gap-1 text-left font-mono text-xs text-primary [overflow-wrap:anywhere]">
                      <ChevronRight className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${open === n.name ? 'rotate-90' : ''}`} aria-hidden="true" />
                      {n.name}
                    </button>
                    <div className="pl-[18px] text-[11px] text-tertiary">{n.os.name || n.os.id || 'Unknown system'}{n.kernel && `, kernel ${n.kernel}`}</div>
                  </td>
                  <td className="px-4 py-2 font-mono text-xs tabular-nums">
                    {n.counts?.urgent == null ? <span className="font-sans text-tertiary">Unknown</span> : <span className={n.counts.urgent > 0 ? 'text-severity-critical' : 'text-secondary'}>{n.counts.urgent}</span>}
                  </td>
                  <td className="px-4 py-2">
                    <Counts counts={n.counts} />
                    {caveats(n).map((c) => <p key={c} className="text-[11px] text-severity-medium">{c}</p>)}
                  </td>
                  <td className="px-4 py-2 font-mono text-xs tabular-nums text-secondary">{n.packages}</td>
                  <td className="px-4 py-2 text-xs text-secondary whitespace-nowrap" title={formatTimestamp(n.updatedAt)}>{formatAgo(n.updatedAt)}</td>
                </tr>
                {open === n.name && <tr><td colSpan={5} className="bg-hubble-darker/40 p-0"><Detail name={n.name} api={api} /></td></tr>}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
