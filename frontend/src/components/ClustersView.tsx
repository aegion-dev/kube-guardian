import { useEffect, useState } from 'react';
import { Boxes } from 'lucide-react';
import { limitIn, useAccess } from '../contexts/AccessContext';
import { useCluster } from '../contexts/ClusterContext';
import { apiBaseOf, clusterHref } from '../services/cluster';
import { FleetVulnerability } from './FleetVulnerability';
import { loadFleetCluster, WORST, worstFirst, type FleetCluster, type FleetGet, type Part } from '../utils/fleet';

const TH = 'px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-tertiary whitespace-nowrap';
const TD = 'px-4 py-3 align-top text-sm text-secondary';

/** A part of a cluster's answer: loading, why it is missing, or its content. */
function Cell<T>({ part, children }: { part: Part<T> | undefined; children: (v: T) => React.ReactNode }) {
  if (!part) return <span className="text-tertiary">Loading…</span>;
  if (!part.ok) return <span className="text-severity-medium">Not known: {part.why}</span>;
  return children(part.value);
}

const Count = ({ n, more, label, cls }: { n: number; more?: boolean; label: string; cls: string }) => (
  <span className={`whitespace-nowrap ${n > 0 ? cls : 'text-tertiary'}`}>{n.toLocaleString('en-US')}{more && '+'} {label}</span>
);

/** Every cluster this UI shows, side by side. Each number is that cluster's own Broker's. */
export function ClustersView({ refreshTick = 0, get }: { refreshTick?: number; get?: FleetGet }) {
  const { clusters } = useCluster();
  const access = useAccess();
  const [data, setData] = useState<Record<string, FleetCluster>>({});

  useEffect(() => {
    let gone = false;
    for (const c of clusters) {
      void loadFleetCluster(apiBaseOf(c.id), get, limitIn(access, c.id)).then((v) => {
        if (!gone) setData((prev) => ({ ...prev, [c.id]: v }));
      });
    }
    return () => { gone = true; };
  }, [clusters, refreshTick, get, access]);

  // In the order of the first cluster that has them.
  const frameworks = new Map<string, string>();
  for (const c of clusters) {
    const f = data[c.id]?.frameworks;
    if (f?.ok) for (const { id, name } of f.value.list) if (!frameworks.has(id)) frameworks.set(id, name);
  }

  const worst = clusters.flatMap((c) => {
    const w = data[c.id]?.workloads;
    return w?.ok ? w.value.worst.map((x) => ({ ...x, cluster: c })) : [];
  }).sort(worstFirst).slice(0, WORST);
  const missing = clusters.filter((c) => data[c.id] && !(data[c.id].workloads.ok));
  const waiting = clusters.filter((c) => !data[c.id]);
  const cut = clusters.some((c) => { const w = data[c.id]?.workloads; return w?.ok && (!w.value.complete || w.value.notComputed > 0); });

  return (
    <div className="mx-auto w-full min-w-0 max-w-6xl space-y-6 p-4 sm:p-6">
      <div>
        <h2 className="text-base font-semibold text-primary">Clusters</h2>
        <p className="mt-1 text-xs text-tertiary">Each row comes from that cluster's own Broker.</p>
      </div>

      <div className="overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
        <table className="w-full" aria-label="Clusters">
          <thead className="border-b border-hubble-border">
            <tr><th className={TH}>Cluster</th><th className={TH}>Version</th><th className={TH}>Nodes</th><th className={TH}>Workloads</th><th className={TH}>Findings</th></tr>
          </thead>
          <tbody className="divide-y divide-hubble-border">
            {clusters.map((c) => {
              const d = data[c.id];
              return (
                <tr key={c.id}>
                  <td className={TD}>
                    <a href={clusterHref(c.id, '#/workloads')} className="inline-flex items-center gap-2 font-medium text-primary hover:underline">
                      <Boxes size={14} className="shrink-0 text-tertiary" aria-hidden />{c.name}
                    </a>
                  </td>
                  <td className={TD}><Cell part={d?.version}>{(v) => v}</Cell></td>
                  <td className={TD}>
                    <Cell part={d?.nodes}>
                      {(n) => (n.total === 0 ? 'None has reported' : <>{n.total} {n.silent > 0 && <span className="text-severity-medium">({n.silent} not reporting)</span>}</>)}
                    </Cell>
                  </td>
                  <td className={TD}>
                    <Cell part={d?.workloads}>
                      {(w) => {
                        const more = !w.complete;
                        return (
                          <div className="space-y-1">
                            <p>{w.total.toLocaleString('en-US')}{more && '+'}</p>
                            <p className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
                              <Count n={w.posture.risk} more={more} label="at risk" cls="text-severity-high" />
                              <Count n={w.posture.warn} more={more} label="warning" cls="text-severity-medium" />
                              <Count n={w.posture.unknown + w.notComputed} more={more} label="unknown" cls="text-secondary" />
                              <Count n={w.posture.ok} more={more} label="ok" cls="text-hubble-success" />
                            </p>
                          </div>
                        );
                      }}
                    </Cell>
                  </td>
                  <td className={TD}>
                    <Cell part={d?.workloads}>
                      {(w) => (
                        <span className="flex flex-col gap-0.5">
                          <Count n={w.critical} more={!w.complete || w.notComputed > 0} label="critical" cls="text-severity-critical" />
                          <Count n={w.high} more={!w.complete || w.notComputed > 0} label="high" cls="text-severity-high" />
                        </span>
                      )}
                    </Cell>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <FleetVulnerability clusters={clusters} get={get} />

      {worst.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
          <table className="w-full" aria-label="Workloads with the most serious findings">
            <caption className="px-4 py-3 text-left">
              <span className="block text-sm font-semibold text-primary">Workloads with the most serious findings</span>
              <span className="block text-xs text-tertiary">
                Of all clusters together, at most {WORST}.
                {missing.length > 0 && ` Without ${missing.map((c) => c.name).join(', ')}, which did not answer.`}
                {waiting.length > 0 && ` Still waiting for ${waiting.map((c) => c.name).join(', ')}.`}
                {cut && ' Some workloads were not read or have no profile yet.'}
              </span>
            </caption>
            <thead className="border-y border-hubble-border">
              <tr><th className={TH}>Workload</th><th className={TH}>Cluster</th><th className={TH}>Findings</th></tr>
            </thead>
            <tbody className="divide-y divide-hubble-border">
              {worst.map((w) => (
                <tr key={`${w.cluster.id}/${w.namespace}/${w.kind}/${w.name}`}>
                  <td className={TD}>
                    <a href={clusterHref(w.cluster.id, `#/workload?ns=${encodeURIComponent(w.namespace)}&kind=${encodeURIComponent(w.kind)}&name=${encodeURIComponent(w.name)}`)} className="font-medium text-primary hover:underline">{w.namespace}/{w.name}</a>
                    <span className="ml-2 text-xs text-tertiary">{w.kind}</span>
                  </td>
                  <td className={TD}>{w.cluster.name}</td>
                  <td className={TD}>
                    <span className="flex gap-3">
                      <Count n={w.critical} label="critical" cls="text-severity-critical" />
                      <Count n={w.high} label="high" cls="text-severity-high" />
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
        <table className="w-full" aria-label="Compliance by cluster">
          <caption className="px-4 py-3 text-left">
            <span className="block text-sm font-semibold text-primary">Compliance</span>
            <span className="block text-xs text-tertiary">Controls per framework, of those kguardian can check. Evidence for an audit, not a verdict.</span>
          </caption>
          <thead className="border-y border-hubble-border">
            <tr><th className={TH}>Framework</th>{clusters.map((c) => <th key={c.id} className={TH}>{c.name}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-hubble-border">
            {frameworks.size === 0 && (
              <tr><td className={TD}>All</td>{clusters.map((c) => <td key={c.id} className={TD}><Cell part={data[c.id]?.frameworks}>{() => 'None'}</Cell></td>)}</tr>
            )}
            {[...frameworks].map(([id, name]) => (
              <tr key={id}>
                <th scope="row" className={`${TD} text-left font-medium text-primary`}>{name}</th>
                {clusters.map((c) => (
                  <td key={c.id} className={TD}>
                    <Cell part={data[c.id]?.frameworks}>
                      {({ list, complete }) => {
                        const s = list.find((f) => f.id === id)?.summary;
                        if (!s) return <span className="text-tertiary">Not in this version</span>;
                        return (
                          <a href={clusterHref(c.id, `#/compliance?tab=${encodeURIComponent(id)}`)} className="flex flex-wrap gap-x-3 text-xs hover:underline">
                            <Count n={s.failing} label="failing" cls="text-severity-critical" />
                            <Count n={s.unknown} label="unknown" cls="text-secondary" />
                            {s.accepted > 0 && <Count n={s.accepted} label="accepted" cls="text-severity-medium" />}
                            <Count n={s.passing} label="passing" cls="text-hubble-success" />
                            {!complete && <span className="text-severity-medium">not every workload was looked at</span>}
                          </a>
                        );
                      }}
                    </Cell>
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default ClustersView;
