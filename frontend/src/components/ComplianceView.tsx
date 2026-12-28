import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ChevronRight, ClipboardCheck, Download } from 'lucide-react';
import { vulnApi, vulnErrorMessage, type VulnApi } from '../services/vulnApi';
import type { ComplianceControl, ComplianceFramework, ComplianceReport, ComplianceResult, ControlStatus } from '../types/compliance';
import { complianceCsv } from '../utils/complianceCsv';
import { formatAgo, formatTimestamp } from '../utils/posture';
import { SectionSkeleton } from './Profile/parts';
import { Button } from './ui/Button';
import { EmptyState } from './ui/EmptyState';
import { Tabs } from './ui/Tabs';
import { VulnErrorState } from './Vulns/parts';

const STATUS: Record<ControlStatus, { label: string; cls: string }> = {
  failing: { label: 'Failing', cls: 'text-severity-critical border-severity-critical/40' },
  unknown: { label: 'Unknown', cls: 'text-tertiary border-dashed border-hubble-border-strong' },
  passing: { label: 'Passing', cls: 'text-hubble-success border-hubble-success/40' },
};
const RANK: Record<ControlStatus, number> = { failing: 0, unknown: 1, passing: 2 };
const TAB_LABEL: Record<string, string> = { 'nsa-cisa': 'NSA/CISA', 'mitre-attack': 'MITRE ATT&CK', cis: 'CIS', 'pci-dss': 'PCI DSS', soc2: 'SOC 2' };

interface Props {
  namespace: string;
  allNamespaces: boolean;
  framework?: string;
  onFrameworkChange: (id: string) => void;
  onOpenWorkload: (ns: string, kind: string, name: string) => void;
  refreshTick?: number;
  api?: VulnApi;
}

/** Workloads behind a control: failing first, then the unknown ones. */
function Workloads({ framework, control, namespace, titles, api, onOpenWorkload }: { framework: string; control: ComplianceControl; namespace?: string; titles: Map<string, string>; api: VulnApi; onOpenWorkload: Props['onOpenWorkload'] }) {
  const [status, setStatus] = useState<'fail' | 'unknown'>(control.fail > 0 ? 'fail' : 'unknown');
  const [items, setItems] = useState<ComplianceResult[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const seq = useRef(0);
  const load = useCallback(
    async (after?: string) => {
      const id = ++seq.current;
      try {
        const p = await api.listComplianceResults({ framework, control: control.id, namespace, status, after, limit: 50 });
        if (id !== seq.current) return;
        setItems((prev) => (after ? [...(prev ?? []), ...p.items] : p.items));
        setNext(p.nextAfter);
        setError(null);
      } catch (e) {
        if (id === seq.current) setError(e);
      }
    },
    [api, framework, control.id, namespace, status],
  );
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch when the row opens or the filter changes
    setItems(null);
    void load();
    return () => {
      seq.current += 1;
    };
  }, [load]);
  return (
    <div className="px-4 py-3 space-y-2">
      <ul className="text-xs text-secondary">
        {control.checks.map((c) => <li key={c}>{titles.get(c) ?? c}</li>)}
      </ul>
      {control.note && <p className="text-xs text-tertiary">{control.note}</p>}
      {control.fail + control.unknown > 0 && (
        <div className="flex gap-2" role="group" aria-label="Workloads shown">
          <Button size="sm" variant={status === 'fail' ? 'primary' : 'secondary'} aria-pressed={status === 'fail'} disabled={control.fail === 0} onClick={() => setStatus('fail')}>{control.fail} failing</Button>
          <Button size="sm" variant={status === 'unknown' ? 'primary' : 'secondary'} aria-pressed={status === 'unknown'} disabled={control.unknown === 0} onClick={() => setStatus('unknown')}>{control.unknown} unknown</Button>
        </div>
      )}
      {Boolean(error) && <p role="alert" className="text-xs text-severity-critical">{vulnErrorMessage(error)}</p>}
      {!items && !error && <SectionSkeleton rows={2} />}
      {items && items.length === 0 && <p className="text-xs text-secondary">{control.pass > 0 ? `All ${control.pass} workloads passed.` : 'No workloads to show.'}</p>}
      {items && items.length > 0 && (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-tertiary">
                {['Workload', 'Check', status === 'fail' ? 'What fails' : 'Why it is unknown'].map((h) => <th key={h} scope="col" className="pr-4 py-1.5 font-medium">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {items.map((w) =>
                w.results.map((r, i) => (
                  <tr key={`${w.namespace}/${w.kind}/${w.name}/${r.check}`} className="border-t border-hubble-border/50 align-top">
                    <td className="pr-4 py-1.5 [overflow-wrap:anywhere]">
                      {i === 0 && (
                        <button type="button" onClick={() => onOpenWorkload(w.namespace, w.kind, w.name)} className="text-left text-accent-fg hover:underline">
                          {w.namespace}/{w.name} <span className="text-tertiary">{w.kind}</span>
                        </button>
                      )}
                    </td>
                    <td className="pr-4 py-1.5 text-secondary">{titles.get(r.check) ?? r.check}</td>
                    <td className="py-1.5 text-primary [overflow-wrap:anywhere]">{r.evidence ?? '-'}</td>
                  </tr>
                )),
              )}
            </tbody>
          </table>
        </div>
      )}
      {next && <Button size="sm" variant="secondary" onClick={() => void load(next)}>Load more</Button>}
    </div>
  );
}

function Controls({ f, report, namespace, api, onOpenWorkload }: { f: ComplianceFramework; report: ComplianceReport; namespace?: string; api: VulnApi; onOpenWorkload: Props['onOpenWorkload'] }) {
  const [open, setOpen] = useState<string | null>(null);
  const titles = new Map(report.checks.map((c) => [c.id, c.title]));
  const rows = [...f.controls].sort((a, b) => RANK[a.status] - RANK[b.status]);
  return (
    <div className="space-y-5">
      <section aria-label="Controls" className="rounded-surface border border-hubble-border bg-hubble-card overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-tertiary">
              {['Control', 'Status', 'Workloads'].map((h) => <th key={h} scope="col" className="px-4 py-2 font-medium">{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => (
              <Fragment key={c.id}>
                <tr data-testid="control-row" className="border-t border-hubble-border align-top">
                  <td className="px-4 py-2">
                    <button type="button" aria-expanded={open === c.id} onClick={() => setOpen(open === c.id ? null : c.id)} className="flex items-start gap-1 text-left text-primary">
                      <ChevronRight className={`mt-1 h-3.5 w-3.5 shrink-0 ${open === c.id ? 'rotate-90' : ''}`} aria-hidden="true" />
                      <span><span className="font-mono text-xs text-tertiary">{c.id}</span> {c.title}</span>
                    </button>
                  </td>
                  <td className="px-4 py-2"><span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${STATUS[c.status].cls}`}>{STATUS[c.status].label}</span></td>
                  <td className="px-4 py-2 text-xs text-secondary">
                    {[c.fail && `${c.fail} failing`, c.unknown && `${c.unknown} unknown`, c.pass && `${c.pass} passing`].filter(Boolean).join(', ') || 'None'}
                  </td>
                </tr>
                {open === c.id && <tr><td colSpan={3} className="bg-hubble-darker/40 p-0"><Workloads framework={f.id} control={c} namespace={namespace} titles={titles} api={api} onOpenWorkload={onOpenWorkload} /></td></tr>}
              </Fragment>
            ))}
          </tbody>
        </table>
      </section>
      {f.notAssessed.length > 0 && (
        <section aria-label="Not assessed" className="rounded-surface border border-dashed border-hubble-border-strong px-4 py-3">
          <h3 className="text-sm font-medium text-primary">Not assessed by kguardian</h3>
          <p className="text-xs text-tertiary">You need other evidence for these.</p>
          <ul className="mt-2 space-y-1 text-xs">
            {f.notAssessed.map((g) => <li key={g.id}><span className="font-mono text-tertiary">{g.id}</span> <span className="text-secondary">{g.title}.</span> <span className="text-tertiary">{g.reason}</span></li>)}
          </ul>
        </section>
      )}
    </div>
  );
}

/**
 * Compliance: framework controls over the checks every workload profile
 * already carries. Evidence for an assessment: no score, and unknown is never
 * drawn as passing.
 */
export function ComplianceView({ namespace, allNamespaces, framework, onFrameworkChange, onOpenWorkload, refreshTick, api = vulnApi }: Props) {
  const ns = allNamespaces ? undefined : namespace;
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const seq = useRef(0);
  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const r = await api.getCompliance({ namespace: ns });
      if (id !== seq.current) return;
      setReport(r);
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e);
    }
  }, [api, ns]);
  // The numbers of another namespace must not stay up while this one loads.
  // eslint-disable-next-line react-hooks/set-state-in-effect -- reset on a scope change
  useEffect(() => setReport(null), [ns]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, scope change and Refresh
    void load();
    return () => {
      seq.current += 1;
    };
  }, [load, refreshTick]);

  const active = report?.frameworks.find((f) => f.id === framework) ?? report?.frameworks[0];
  const download = async (f: ComplianceFramework) => {
    setExporting(true);
    setExportError(null);
    try {
      const all: ComplianceResult[] = [];
      let after: string | undefined;
      do {
        const p = await api.listComplianceResults({ framework: f.id, namespace: ns, after, limit: 200 });
        all.push(...p.items);
        after = p.nextAfter ?? undefined;
      } while (after);
      const url = URL.createObjectURL(new Blob([complianceCsv(f, all)], { type: 'text/csv' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = `kguardian-${f.id}${ns ? `-${ns}` : ''}-${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      // Never a partial file: it would read as the whole evidence.
      setExportError(vulnErrorMessage(e));
    } finally {
      setExporting(false);
    }
  };

  const w = report?.workloads;
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 max-w-3xl">
            <h2 className="text-base font-semibold text-primary">Compliance</h2>
            <p className="text-xs text-tertiary mt-0.5">{report?.disclaimer ?? 'What kguardian found on the running workloads, by framework control.'}</p>
          </div>
          {active && w && w.total > 0 && <Button size="sm" variant="secondary" leftIcon={Download} disabled={exporting} onClick={() => void download(active)}>{exporting ? 'Exporting' : 'Export CSV'}</Button>}
        </div>
        {exportError && <p role="alert" className="text-xs text-severity-critical">Nothing was exported: {exportError}</p>}
        {Boolean(error) && report && <p role="alert" className="text-xs text-severity-critical">Could not refresh: {vulnErrorMessage(error)}</p>}
        {!report && (error ? <VulnErrorState error={error} unsupportedTitle="Compliance report not available" onRetry={() => void load()} /> : <SectionSkeleton rows={6} />)}
        {report && w && w.total === 0 && <EmptyState icon={ClipboardCheck} title="No running workloads" description={`Nothing was checked${ns ? ` in ${ns}` : ''}.`} />}
        {report && w && w.total > 0 && active && (
          <>
            <p className="text-xs text-secondary">
              {w.total} workload{w.total === 1 ? '' : 's'} in {ns ?? 'all namespaces'}.
              {w.evaluated < w.total && ` ${w.total - w.evaluated} of them ${w.total - w.evaluated === 1 ? 'has' : 'have'} no current evidence and count${w.total - w.evaluated === 1 ? 's' : ''} as unknown.`}
              {report.oldestEvidenceAt && <> Oldest evidence: <span title={formatTimestamp(report.oldestEvidenceAt)}>{formatAgo(report.oldestEvidenceAt)}</span>.</>}
            </p>
            {w.truncated && <p className="text-xs text-severity-medium">Only the first {w.total} workloads were read, so no control is shown as passing. Pick a namespace for a full report.</p>}
            <Tabs tabs={report.frameworks.map((f) => ({ id: f.id, label: TAB_LABEL[f.id] ?? f.name }))} active={active.id} onChange={onFrameworkChange} label="Frameworks" idPrefix="compliance" />
            <div role="tabpanel" id={`compliance-panel-${active.id}`} aria-labelledby={`compliance-tab-${active.id}`} tabIndex={0} className="space-y-3 focus-visible:outline-none">
              <p className="text-xs text-secondary">
                <a href={active.reference} target="_blank" rel="noopener noreferrer" className="text-accent-fg hover:underline">{active.name}</a>: {active.summary.failing} failing, {active.summary.unknown} unknown, {active.summary.passing} passing, {active.summary.notAssessed} not assessed.
              </p>
              <Controls key={`${active.id}/${ns ?? ''}`} f={active} report={report} namespace={ns} api={api} onOpenWorkload={onOpenWorkload} />
            </div>
          </>
        )}
      </div>
    </div>
  );
}

export default ComplianceView;
