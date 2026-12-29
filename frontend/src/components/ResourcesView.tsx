import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Gauge } from 'lucide-react';
import { vulnApi, vulnErrorMessage, type VulnApi } from '../services/vulnApi';
import type { RequestState, ResourceAdvice, ResourceItem, ResourceRecommendations } from '../types/resources';
import { formatBytes, formatMillicores } from '../utils/compute';
import { formatAgo } from '../utils/posture';
import { hasState, resourcesYaml, sortResources, type ResourceFilter } from '../utils/resources';
import { SectionSkeleton } from './Profile/parts';
import { CopyButton } from './ui/CopyButton';
import { EmptyState } from './ui/EmptyState';
import { VulnErrorState } from './Vulns/parts';

const TH = 'px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-tertiary whitespace-nowrap';
const TD = 'px-4 py-3 align-top text-xs text-secondary';
/** Rows drawn at once; the filters reach the rest. */
const SHOWN = 200;

const STATE: Record<RequestState, { text: string; cls: string }> = {
  low: { text: 'too low', cls: 'text-severity-high' },
  throttled: { text: 'held back', cls: 'text-severity-medium' },
  unset: { text: 'not set', cls: 'text-severity-medium' },
  high: { text: 'too high', cls: 'text-severity-low' },
  ok: { text: 'fits', cls: 'text-hubble-success' },
  unknown: { text: 'not known yet', cls: 'text-tertiary' },
};

const FILTERS: { id: ResourceFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'low', label: 'Too low' },
  { id: 'unset', label: 'Not set' },
  { id: 'high', label: 'Too high' },
  { id: 'unknown', label: 'Not known yet' },
];

function Advice({ a, format, used, limit }: { a: ResourceAdvice; format: (n: number | null) => string; used: string; limit: number | null }) {
  const change = a.suggestedRequest !== null && a.state !== 'ok' && a.suggestedRequest !== a.request;
  return (
    <div className="space-y-0.5">
      <p className="whitespace-nowrap">
        <span className="font-mono text-primary">{a.request !== null ? format(a.request) : a.state === 'unknown' ? '—' : 'none'}</span>
        {change && <> → <span className="font-mono font-medium text-primary">{format(a.suggestedRequest)}</span></>}
        <span className={`ml-2 ${STATE[a.state].cls}`}>{STATE[a.state].text}</span>
      </p>
      <p className="text-[11px] text-tertiary">{used}{a.limit !== null && `, limit ${format(a.limit)}`}{a.limit !== null && limit !== null && limit !== a.limit && <> → <span className="font-mono text-primary">{format(limit)}</span></>}</p>
    </div>
  );
}

function notes(i: ResourceItem): string[] {
  const out: string[] = [];
  if (i.oomKills > 0) out.push('Killed for want of memory in this time.');
  if (i.throttled) out.push(`Held back by its CPU limit in ${Math.round(i.throttledRatio * 100)}% of periods, so it may want more CPU than it used. Raise or remove the limit first.`);
  if (i.silentPods > 0) out.push(`${i.silentPods === 1 ? 'One more pod is on a node that sends' : `${i.silentPods} more pods are on nodes that send`} no measurements now.`);
  if (!i.measured) out.push('It runs, and there are no samples that kguardian can tie to it.');
  else if (i.cpu.state === 'unknown') out.push(`${i.hours < 1 ? 'Less than an hour' : `${Math.floor(i.hours)} h`} of history; a suggestion needs 24 h.`);
  return out;
}

interface Props {
  namespace: string;
  allNamespaces: boolean;
  refreshTick?: number;
  onOpenWorkload: (namespace: string, kind: string, name: string) => void;
  api?: Pick<VulnApi, 'getResourceRecommendations'>;
}

/** What each running container requests next to what it used. Nothing is applied from here. */
export function ResourcesView({ namespace, allNamespaces, refreshTick, onOpenWorkload, api = vulnApi }: Props) {
  const ns = allNamespaces ? undefined : namespace;
  const [data, setData] = useState<ResourceRecommendations | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [filter, setFilter] = useState<ResourceFilter>('all');
  const [text, setText] = useState('');
  const seq = useRef(0);
  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const r = await api.getResourceRecommendations({ namespace: ns });
      if (id !== seq.current) return;
      setData(r);
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e);
    }
  }, [api, ns]);
  // The numbers of another namespace must not stay up while this one loads.
  // eslint-disable-next-line react-hooks/set-state-in-effect -- reset on a scope change
  useEffect(() => setData(null), [ns]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, scope change and Refresh
    void load();
    return () => {
      seq.current += 1;
    };
  }, [load, refreshTick]);

  const sorted = useMemo(() => sortResources(data?.items ?? []), [data]);
  const named = useMemo(() => {
    const t = text.trim().toLowerCase();
    return t ? sorted.filter((i) => `${i.namespace}/${i.name}/${i.container}`.toLowerCase().includes(t)) : sorted;
  }, [sorted, text]);
  const of = (f: ResourceFilter) => (f === 'all' ? named : named.filter((i) => hasState(i, f) || (f === 'low' && hasState(i, 'throttled'))));
  const rows = of(filter);
  const t = data?.totals;

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-6 space-y-5">
        <div className="max-w-3xl">
          <h2 className="text-base font-semibold text-primary">Resources</h2>
          <p className="text-xs text-tertiary mt-0.5">What each running container requests, next to what it used{data?.enabled ? ` over the last ${data.days === 1 ? 'day' : `${data.days} days`}` : ''}. kguardian does not change any of it.</p>
        </div>
        {Boolean(error) && data && <p role="alert" className="text-xs text-severity-critical">Could not refresh: {vulnErrorMessage(error)}</p>}
        {!data && (error ? <VulnErrorState error={error} unsupportedTitle="Recommendations not available" onRetry={() => void load()} /> : <SectionSkeleton rows={6} />)}
        {data && !data.enabled && <EmptyState icon={Gauge} title="No usage history" description="The Broker keeps no compute history (compute.history.retentionDays is 0), so there is nothing to go by." />}
        {data?.enabled && !data.computedAt && <EmptyState icon={Gauge} title="Not worked out yet" description={data.failed ? "The Broker tried and failed. Its log says why." : 'The Broker does this every hour, the first time some minutes after it starts.'} />}
        {data?.enabled && data.computedAt && t && (
          <>
            <div className="space-y-1 text-xs text-secondary">
              <p>
                {t.containers} container{t.containers === 1 ? '' : 's'} in {ns ?? 'all namespaces'}, worked out {formatAgo(data.computedAt)}.
                {t.unknown > 0 && ` ${t.unknown} of them ${t.unknown === 1 ? 'has' : 'have'} too little history, or no samples, and ${t.unknown === 1 ? 'is' : 'are'} not in the sums below.`}
              </p>
              {(t.cpuOverMillis > 0 || t.memoryOverBytes > 0) && <p>Requested but not needed: <span className="font-mono text-primary">{formatMillicores(t.cpuOverMillis)}</span> of CPU and <span className="font-mono text-primary">{formatBytes(t.memoryOverBytes)}</span> of memory, over all pods.</p>}
              {(t.cpuUnderMillis > 0 || t.memoryUnderBytes > 0) && <p>Needed but not requested: <span className="font-mono text-primary">{formatMillicores(t.cpuUnderMillis)}</span> of CPU and <span className="font-mono text-primary">{formatBytes(t.memoryUnderBytes)}</span> of memory. The scheduler does not know of it, so nodes can be fuller than they look.</p>}
            </div>
            {data.failed && <p role="alert" className="text-xs text-severity-medium">The last calculation failed; these numbers are from the one before. The Broker's log says why.</p>}
            {data.stale && !data.failed && <p role="alert" className="text-xs text-severity-medium">These numbers are old: the Broker works them out every hour and has not managed to since. Its log says why.</p>}
            {data.truncated && <p className="text-xs text-severity-medium">Only the first {t.containers} containers were read. Pick a namespace for the rest.</p>}
            <div className="flex flex-wrap items-center gap-2">
              {FILTERS.map((f) => (
                <button key={f.id} type="button" aria-pressed={filter === f.id} onClick={() => setFilter(f.id)}
                  className={`rounded-control border px-2.5 py-1 text-xs ${filter === f.id ? 'border-hubble-accent text-primary' : 'border-hubble-border text-secondary hover:text-primary'}`}>
                  {f.label} <span className="font-mono text-tertiary">{of(f.id).length}</span>
                </button>
              ))}
              <input type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Filter by name" aria-label="Filter by name"
                className="ml-auto w-full sm:w-56 rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1 text-xs text-primary placeholder:text-tertiary" />
            </div>
            {rows.length === 0 ? <p className="text-xs text-tertiary">None.</p> : (
              <div className="relative overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
                <table className="w-full" aria-label="Resource requests">
                  <thead className="border-b border-hubble-border">
                    <tr><th className={TH}>Container</th><th className={TH}>CPU request</th><th className={TH}>Memory request</th><th className={TH}><span className="sr-only">Copy</span></th></tr>
                  </thead>
                  <tbody className="divide-y divide-hubble-border">
                    {rows.slice(0, SHOWN).map((i) => {
                      const yaml = resourcesYaml(i);
                      const known = i.cpu.state !== 'unknown';
                      return (
                        <tr key={`${i.namespace}/${i.kind}/${i.name}/${i.container}`}>
                          <td className={`${TD} min-w-[14rem]`}>
                            <button type="button" onClick={() => onOpenWorkload(i.namespace, i.kind, i.name)} className="text-left font-medium text-primary hover:underline [overflow-wrap:anywhere]">{i.name}</button>
                            <p className="text-[11px] text-tertiary [overflow-wrap:anywhere]">{i.kind} in {i.namespace}, container {i.container}{i.measured && `, ${i.pods} pod${i.pods === 1 ? '' : 's'}`}</p>
                            {notes(i).map((n) => <p key={n} className="mt-0.5 text-[11px] text-secondary">{n}</p>)}
                          </td>
                          <td className={TD}><Advice a={i.cpu} format={formatMillicores} limit={i.cpu.limit === null || i.cpu.suggestedRequest === null ? null : Math.max(i.cpu.limit, i.cpu.suggestedRequest)} used={known ? `used ${formatMillicores(i.cpuP95)} (95% of the time), peak ${formatMillicores(i.cpuPeak)}` : 'no figure yet'} /></td>
                          <td className={TD}><Advice a={i.memory} format={formatBytes} limit={i.suggestedMemoryLimit} used={known ? `peak ${formatBytes(i.memoryPeak)}` : 'no figure yet'} /></td>
                          <td className={`${TD} text-right`}>{yaml && <CopyButton text={yaml} label="Copy YAML" ariaLabel={`Copy resources of ${i.name}, container ${i.container}`} />}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-[11px] text-tertiary">Copy YAML has CPU and memory only. Keep other entries your container has, such as GPUs or ephemeral storage. A pod whose requests equal its limits loses its Guaranteed class when only the requests go down.</p>
            {rows.length > SHOWN && <p className="text-xs text-tertiary">The first {SHOWN} of {rows.length}. Filter by name for the rest.</p>}
          </>
        )}
      </div>
    </div>
  );
}

export default ResourcesView;
