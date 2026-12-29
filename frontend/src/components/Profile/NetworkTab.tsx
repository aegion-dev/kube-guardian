import { ArrowDownLeft, ArrowUpRight, DoorOpen, Globe, Network, ShieldAlert } from 'lucide-react';
import type { AppliedPolicies, AppliedSide, DnsNames, NetworkDimension, OutsideAccess, WayIn } from '../../types/profile';
import { peerLabel } from '../../utils/profileView';
import { asStatus, formatAgo, formatTimestamp } from '../../utils/posture';
import { EmptyState } from '../ui/EmptyState';
import { Fact, Panel, Reasons, StatusPill } from './parts';

const SIDE: Record<AppliedSide['state'], { label: string; cls: string }> = {
  restricted: { label: 'Restricted', cls: 'text-hubble-success' },
  open: { label: 'Open', cls: 'text-severity-high' },
  unknown: { label: 'Unknown', cls: 'text-tertiary' },
};

/** What the policies applied in the cluster do to this workload. */
function Applied({ v }: { v: AppliedPolicies }) {
  const restricted = v.ingress.state === 'restricted' || v.egress.state === 'restricted';
  return (
    <dl className="divide-y divide-hubble-border" aria-label="Applied policies">
      {(['ingress', 'egress'] as const).map((dir) => {
        const s = v[dir];
        return (
          <Fact key={dir} label={dir === 'ingress' ? 'Ingress' : 'Egress'}>
            <span className={SIDE[s.state].cls}>{SIDE[s.state].label}</span>
            {s.reason && <span className="text-secondary">: {s.reason}</span>}
            {s.policies.length > 0 && <span className="block font-mono text-xs text-tertiary [overflow-wrap:anywhere]">{s.policies.join(', ')}</span>}
          </Fact>
        );
      })}
      {restricted && v.cniEnforcement !== 'enforced' && (
        <Fact label="Enforcement">
          <span className="text-severity-high">{v.cniEnforcement === 'unenforced' ? 'The CNI does not enforce network policies, so these have no effect.' : 'The CNI is not known to enforce network policies on every node it runs on.'}</span>
        </Fact>
      )}
      <Fact label="Reported"><span title={formatTimestamp(v.reportedAt)}>{formatAgo(v.reportedAt)}</span></Fact>
    </dl>
  );
}

const KIND: Record<string, string> = {
  LoadBalancer: 'Load balancer',
  NodePort: 'Port on every node',
  ExternalIP: 'External IP',
  HostPort: 'Port on its node',
  HostNetwork: "On the node's network",
  Ingress: 'Ingress',
  Gateway: 'Gateway',
};

const FROM: Record<WayIn['scope'], string> = {
  public: 'Internet address',
  private: 'Private address',
  unknown: 'Address not known to be public or private',
};

/** What opens this workload to addresses outside the cluster. */
function Outside({ v }: { v: OutsideAccess }) {
  return (
    <div className="px-4 py-3 space-y-2 text-xs text-secondary">
      {v.state === 'open' && (
        <ul className="divide-y divide-hubble-border" aria-label="Ways in from outside the cluster">
          {v.ways.map((w) => (
            <li key={`${w.kind}-${w.name}-${w.through}-${w.scope}-${w.ports.join()}`} className="py-2 first:pt-0 last:pb-0 space-y-0.5">
              <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                <span className="text-sm text-primary">{KIND[w.kind] ?? w.kind}</span>
                <span className={w.scope === 'public' ? 'text-severity-high' : ''}>{FROM[w.scope]}{w.limited ? ', listed ranges only' : ''}</span>
              </div>
              <div className="font-mono [overflow-wrap:anywhere]">
                {w.name === 'Pod' ? 'Set in the pod itself' : w.name}
                {w.through && ` through ${w.through}`}
              </div>
              <div className="font-mono text-tertiary [overflow-wrap:anywhere]">{[...w.hosts, ...w.addresses, ...w.ports].join(' ')}{w.more ? ` and ${w.more} more` : ''}</div>
            </li>
          ))}
        </ul>
      )}
      {v.state === 'none' && <p>No way in was found. Tunnels, proxies you run yourself and routing outside Kubernetes do not show here.</p>}
      {v.state === 'unknown' && <p>Unknown: {v.reason}.</p>}
      {v.state === 'open' && v.reason && <p>There may be more: {v.reason}.</p>}
      {v.state === 'open' && <p>Network policies and logins on the way are not taken into account. A private address can still be forwarded from the internet.</p>}
      <p className="text-tertiary" title={formatTimestamp(v.reportedAt)}>Reported {formatAgo(v.reportedAt)}</p>
    </div>
  );
}

/** What its containers looked up, and where it led. */
function Names({ v }: { v: DnsNames }) {
  const more = v.namesTotal - v.names.length;
  return (
    <div className="px-4 py-3 space-y-2 text-xs text-secondary">
      {v.mode === 'unavailable' && <p>At least one of its nodes cannot read DNS answers, so names can be missing.</p>}
      {v.mode === null && <p>None of its nodes reported in the last 15 minutes. This is what they saw before.</p>}
      {v.names.length === 0 ? (
        <p>No names seen. Lookups over TCP, TLS or HTTPS, or to an unusual port, do not show here.</p>
      ) : (
        <ul className="divide-y divide-hubble-border" aria-label="Names and where they led">
          {v.names.map((n) => (
            <li key={n.name} className="py-2 first:pt-0 last:pb-0">
              <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                <span className="font-mono text-primary [overflow-wrap:anywhere]">{n.name}</span>
                <span className="text-tertiary" title={formatTimestamp(n.lastSeen)}>{formatAgo(n.lastSeen)}</span>
              </div>
              <div className="font-mono text-tertiary [overflow-wrap:anywhere]">
                {n.addresses.join(' ')}
                {n.addressesTotal > n.addresses.length && ` and ${n.addressesTotal - n.addresses.length} more`}
              </div>
            </li>
          ))}
        </ul>
      )}
      {more > 0 && <p>Showing the latest {v.names.length} of {v.namesTotal} names.</p>}
      {!v.namesComplete && <p>There were more than kguardian could keep, so names can be missing.</p>}
    </div>
  );
}

export function NetworkTab({ dim }: { dim: NetworkDimension }) {
  // The Broker gave up reading flows within its bounded window: not the same as no flows.
  const unread = dim.reasons.find((r) => r.code === 'network_unread');
  const status = asStatus(dim.status);
  const audit = dim.policy.audit;
  const applied = dim.policy.enforced;
  return (
    <div className="space-y-4">
      <Panel icon={ShieldAlert} title="Policy" hint={applied ? 'Applied network policies, and AuditNetworkPolicy verdicts in the last 24h.' : 'AuditNetworkPolicy verdicts in the last 24h. Applied NetworkPolicies are not reported to the Broker.'} action={<StatusPill status={status} />}>
        <div className="px-4 py-3 space-y-3">
          <Reasons reasons={dim.reasons} />
          {applied && <Applied v={applied} />}
          {audit ? (
            <dl className="divide-y divide-hubble-border">
              <Fact label="Audit policies">
                <span className="font-mono">{audit.policies.map((p) => `${p.namespace}/${p.name}`).join(', ')}</span>
              </Fact>
              <Fact label={`Allow (${audit.windowHours}h)`}><span className="font-mono tabular-nums">{audit.allow}</span></Fact>
              <Fact label={`Would deny (${audit.windowHours}h)`}>
                <span className={`font-mono tabular-nums ${audit.wouldDeny > 0 ? 'text-severity-high' : ''}`}>{audit.wouldDeny}</span>
              </Fact>
              <Fact label="Last verdict"><span title={formatTimestamp(audit.lastVerdictAt)}>{formatAgo(audit.lastVerdictAt)}</span></Fact>
            </dl>
          ) : (
            <p className="text-xs text-tertiary">No audit policy covers this workload, so its network posture is unknown. Flows are still summarised below.</p>
          )}
        </div>
      </Panel>

      {dim.outsideAccess && (
        <Panel icon={DoorOpen} title="Access from outside" hint="From Services, Ingresses, Gateway routes and host ports.">
          <Outside v={dim.outsideAccess} />
        </Panel>
      )}

      {dim.dnsNames && (
        <Panel icon={Globe} title="Names looked up" hint="From DNS answers its containers received. Names in the cluster are left out.">
          <Names v={dim.dnsNames} />
        </Panel>
      )}

      <Panel icon={Network} title="Observed peers" hint={dim.coverage.note || undefined}>
        {dim.peers.length === 0 ? (
          unread ? (
            <EmptyState icon={Network} compact title="Network not read" description={dim.coverage.note || unread.message} />
          ) : (
            <EmptyState icon={Network} compact title="No flows observed" description="kguardian has not recorded traffic for this workload's pods. Absence of flows is not proof it is unreachable." />
          )
        ) : (
          <>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-px bg-hubble-border border-b border-hubble-border">
              {(['ingress', 'egress'] as const).map((dir) => {
                const s = dim.summary[dir];
                return (
                  <div key={dir} className="bg-hubble-card px-4 py-2.5 text-xs">
                    <div className="text-[11px] uppercase tracking-wide text-tertiary">{dir}</div>
                    <div className="mt-0.5 font-mono tabular-nums text-primary">
                      {s.peers} peer{s.peers === 1 ? '' : 's'}
                      {s.external > 0 && <span className="ml-2 text-severity-high">{s.external} external</span>}
                    </div>
                    <div className="mt-0.5 font-mono text-tertiary [overflow-wrap:anywhere]">{s.ports.join(' ') || '—'}</div>
                  </div>
                );
              })}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-[11px] uppercase tracking-wide text-tertiary">
                  <tr className="border-b border-hubble-border">
                    <th scope="col" className="text-left font-medium px-4 py-2">Direction</th>
                    <th scope="col" className="text-left font-medium px-3 py-2">Peer</th>
                    <th scope="col" className="text-left font-medium px-3 py-2">Port</th>
                    <th scope="col" className="text-right font-medium px-3 py-2">Flows</th>
                    <th scope="col" className="text-left font-medium px-3 py-2">Last seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hubble-border">
                  {dim.peers.map((p, i) => {
                    const l = peerLabel(p.peer);
                    return (
                      <tr key={`${p.direction}-${p.protocol}-${p.port}-${l.primary}-${i}`}>
                        <td className="px-4 py-2 text-xs text-secondary whitespace-nowrap">
                          <span className="inline-flex items-center gap-1">
                            {p.direction === 'ingress' ? <ArrowDownLeft className="w-3.5 h-3.5" aria-hidden /> : <ArrowUpRight className="w-3.5 h-3.5" aria-hidden />}
                            {p.direction}
                          </span>
                        </td>
                        <td className="px-3 py-2 min-w-52">
                          <div className={`font-mono text-xs [overflow-wrap:anywhere] ${p.peer.kind === 'external' ? 'text-severity-high' : 'text-primary'}`}>{l.primary}</div>
                          {!!p.names?.length && (
                            <div className="font-mono text-xs text-primary [overflow-wrap:anywhere]" title="Names it looked up that led to this address">
                              {p.names.join(', ')}
                              {(p.namesTotal ?? 0) > p.names.length && ` and ${(p.namesTotal ?? 0) - p.names.length} more`}
                            </div>
                          )}
                          <div className="text-[11px] text-tertiary">{l.secondary}</div>
                        </td>
                        <td className="px-3 py-2 font-mono text-xs whitespace-nowrap">{p.protocol}/{p.port ?? '?'}</td>
                        <td className="px-3 py-2 text-right font-mono text-xs tabular-nums text-secondary">{p.flows}</td>
                        <td className="px-3 py-2 text-xs text-secondary whitespace-nowrap" title={formatTimestamp(p.lastSeen)}>{formatAgo(p.lastSeen)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {dim.truncated && <p className="px-4 py-2 text-[11px] text-tertiary border-t border-hubble-border">Showing the first {dim.peers.length} peers; more exist.</p>}
          </>
        )}
      </Panel>
    </div>
  );
}
