import { KeyRound } from 'lucide-react';
import type { RbacDimension } from '../../types/profile';
import { SEVERITY_BADGE_CLASS } from '../../utils/severity';
import { asStatus, findingSeverity } from '../../utils/posture';
import { EmptyState } from '../ui/EmptyState';
import { Fact, Panel, Reasons, StatusPill } from './parts';

/** What the workload's ServiceAccount is allowed to do. Informational: not part of the posture rollup. */
export function RbacTab({ dim }: { dim?: RbacDimension }) {
  const a = dim?.analysis;
  if (!dim || !a) {
    return (
      <div className="rounded-surface border border-hubble-border bg-hubble-card">
        <EmptyState
          icon={KeyRound}
          title="No RBAC data"
          description={
            dim
              ? dim.reasons.map((r) => r.message).join(' ')
              : 'This Broker does not report RBAC. Upgrade it to see what the ServiceAccount is allowed to do.'
          }
        />
      </div>
    );
  }
  const status = asStatus(dim.status);
  return (
    <Panel
      icon={KeyRound}
      title="ServiceAccount permissions"
      hint="What it is allowed to do, not what it was seen doing. Does not affect the posture."
      action={<StatusPill status={status} />}
    >
      <div className="px-4 py-3 space-y-3">
        <dl className="max-w-sm">
          <Fact label="ServiceAccount">
            <span className="font-mono">{a.serviceAccount}</span>
          </Fact>
          <Fact label="Roles bound">{a.boundRoleCount}</Fact>
          <Fact label="Any cluster-wide">{a.clusterWide ? 'Yes' : 'No'}</Fact>
        </dl>
        <Reasons reasons={dim.reasons} />
      </div>
      {a.findings.length > 0 ? (
        <ul aria-label="Permission findings" className="divide-y divide-hubble-border border-t border-hubble-border">
          {a.findings.map((f) => (
            <li key={`${f.id}/${f.clusterWide}/${f.role}/${f.binding}`} className="px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`shrink-0 rounded-md border px-1.5 py-px text-[11px] font-medium ${SEVERITY_BADGE_CLASS[findingSeverity(f.severity)]}`}>{f.severity}</span>
                <span className="text-sm font-medium text-primary">{f.title}</span>
              </div>
              <p className="mt-1 text-xs text-secondary">{f.detail}</p>
              <p className="mt-1 text-[11px] text-tertiary [overflow-wrap:anywhere]">
                role <span className="font-mono">{f.role}</span>, bound by <span className="font-mono">{f.binding}</span>,{' '}
                {f.clusterWide ? 'cluster-wide' : 'in one namespace'}
              </p>
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-4 py-3 border-t border-hubble-border text-xs text-secondary">
          {status === 'ok' ? 'No risky permission is granted.' : 'No risky permission in the grants kguardian could read. That is not a pass.'}
        </p>
      )}
    </Panel>
  );
}
