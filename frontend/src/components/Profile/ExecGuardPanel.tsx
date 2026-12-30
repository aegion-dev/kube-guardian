import { ShieldBan } from 'lucide-react';
import type { ProfileExecGuard } from '../../types/profile';
import { formatAgo } from '../../utils/posture';
import { SEVERITY_BADGE_CLASS } from '../../utils/severity';
import { asUtc } from '../../utils/vulnView';
import { Panel } from './parts';

const MODE_TEXT: Record<string, string> = {
  block: 'Programs the image did not ship are refused.',
  audit: 'Programs the image did not ship are reported. Nothing is refused.',
  unavailable: 'The exec guard is on for this workload, but at least one of its nodes cannot run it. Nothing is reported or refused there.',
};

const ORIGIN_TEXT: Record<string, string> = {
  writableLayer: 'written after the container was created',
  memfd: 'only in memory',
  deleted: 'deleted before it was started',
  dev: 'in /dev, or another file every container is given',
  ownMount: 'on a filesystem the container mounted',
};

/** Programs the exec guard refused or reported (contract 2.11). Null when it never covered the workload. */
export function ExecGuardPanel({ guard }: { guard: ProfileExecGuard | null | undefined }) {
  if (!guard) return null;
  const more = guard.programsTotal - guard.programs.length;
  return (
    <Panel icon={ShieldBan} title="Exec guard" hint="Programs its images did not ship; never sets posture">
      <div className="px-4 py-3 space-y-3 text-xs">
        <p className="text-secondary" data-testid="exec-guard-mode" data-mode={guard.mode ?? 'none'}>
          {guard.mode ? (MODE_TEXT[guard.mode] ?? guard.mode) : 'No node has reported in the last 15 minutes, so it is not known whether the workload is guarded now.'}
        </p>
        {guard.programs.length === 0 ? (
          guard.mode && guard.mode !== 'unavailable' && guard.programsComplete && <p className="text-tertiary">None so far.</p>
        ) : (
          <ul className="space-y-2" aria-label="Programs the image did not ship">
            {guard.programs.map((p) => (
              <li key={`${p.container}/${p.path}/${p.blocked}/${p.byLoader}`} className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-md border px-1.5 py-px text-[11px] font-medium ${SEVERITY_BADGE_CLASS[p.blocked ? 'high' : 'medium']}`}>{p.blocked ? 'Refused' : 'Ran'}</span>
                  <span className="font-mono text-primary [overflow-wrap:anywhere]">{p.path}</span>
                  {p.container && <span className="text-tertiary">container <span className="font-mono">{p.container}</span></span>}
                </div>
                <p className="text-[11px] text-tertiary">
                  {ORIGIN_TEXT[p.origin] ?? p.origin}, started by <span className="font-mono [overflow-wrap:anywhere]">{p.process || 'an unknown process'}</span>
                  {p.byLoader && ' through the dynamic loader'}, {p.count === 1 ? 'once' : `at least ${p.count.toLocaleString('en-US')} times`}, last {formatAgo(asUtc(p.lastSeen))}
                </p>
              </li>
            ))}
          </ul>
        )}
        {(more > 0 || !guard.programsComplete) && (
          <p className="text-[11px] text-tertiary" data-testid="exec-guard-more">
            {more > 0 && `${more} more not listed. `}
            {!guard.programsComplete && 'There were more than kguardian keeps, or reports were lost. The Controller log can have more.'}
          </p>
        )}
      </div>
    </Panel>
  );
}
