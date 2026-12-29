import { Unplug } from 'lucide-react';
import type { GuardedConnection, ProfileConnectionGuard } from '../../types/profile';
import { formatAgo } from '../../utils/posture';
import { SEVERITY_BADGE_CLASS } from '../../utils/severity';
import { asUtc } from '../../utils/vulnView';
import { Panel } from './parts';

const MODE_TEXT: Record<string, string> = {
  block: 'Connections that its guarded policies do not allow are refused.',
  audit: 'Connections that its guarded policies do not allow are reported. Nothing is refused.',
  noPolicy: 'The connection guard is on, but some or all of its pods may connect to anything: no audit policy with the annotation kguardian.dev/connection-guard: "on" limits them, or that policy has an error. No policy can limit pods on their node\'s network.',
  unavailable: 'The connection guard is on for this workload, but not all of its pods are guarded: a node cannot run it or gets no rules, or the policies cannot be enforced. The logs of the Controller and the evaluator say which.',
};

/** Who it went to, or null when kguardian does not know the address. */
function peerText({ peer }: GuardedConnection) {
  if (!peer) return null;
  if (peer.kind === 'node') return 'a node, or a pod on its network';
  const kind = peer.kind === 'service' ? 'Service' : (peer.workloadKind ?? 'Pod');
  return `${kind} ${peer.namespace ? `${peer.namespace}/` : ''}${peer.name}`;
}

function target({ address, port, protocol }: GuardedConnection) {
  if (protocol === 'raw') return address ? `${address}, raw packets` : 'Raw packets, to an address that is not known';
  return `${address?.includes(':') ? `[${address}]` : (address ?? 'unknown')}:${port} ${protocol}`;
}

/** Connections the connection guard refused or reported (contract 2.14). Null when it never covered the workload. */
export function ConnectionGuardPanel({ guard }: { guard: ProfileConnectionGuard | null | undefined }) {
  if (!guard) return null;
  const more = guard.connectionsTotal - guard.connections.length;
  const working = guard.mode === 'block' || guard.mode === 'audit';
  return (
    <Panel icon={Unplug} title="Connection guard" hint="Outgoing connections its policies do not allow; never sets posture">
      <div className="px-4 py-3 space-y-3 text-xs">
        <p className="text-secondary" data-testid="connection-guard-mode" data-mode={guard.mode ?? 'none'}>
          {guard.mode ? (MODE_TEXT[guard.mode] ?? guard.mode) : 'No node has reported in the last 15 minutes, so it is not known whether the workload is guarded now.'}
        </p>
        {guard.connections.length === 0 ? (
          working && guard.connectionsComplete && <p className="text-tertiary">None so far.</p>
        ) : (
          <ul className="space-y-2" aria-label="Connections no policy allows">
            {guard.connections.map((c) => (
              <li key={`${c.container}/${c.address}/${c.port}/${c.protocol}/${c.blocked}`} className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-md border px-1.5 py-px text-[11px] font-medium ${SEVERITY_BADGE_CLASS[c.blocked ? 'high' : 'medium']}`}>{c.blocked ? 'Refused' : 'Let through'}</span>
                  <span className="font-mono text-primary [overflow-wrap:anywhere]">{target(c)}</span>
                  {c.container && <span className="text-tertiary">container <span className="font-mono">{c.container}</span></span>}
                </div>
                <p className="text-[11px] text-tertiary [overflow-wrap:anywhere]">
                  {peerText(c) ?? (c.address ? 'not an address of a pod or Service that kguardian knows' : 'the program writes the address itself')}, first tried by <span className="font-mono">{c.process || 'an unknown process'}</span>, {c.count === 1 ? 'once' : `at least ${c.count.toLocaleString('en-US')} times`}, last {formatAgo(asUtc(c.lastSeen))}
                </p>
              </li>
            ))}
          </ul>
        )}
        {(more > 0 || !guard.connectionsComplete) && (
          <p className="text-[11px] text-tertiary" data-testid="connection-guard-more">
            {more > 0 && `${more} more not listed. `}
            {!guard.connectionsComplete && 'There can be more: kguardian keeps a limited number, and for a time it had no rules to judge by or lost reports. The Controller log can have more.'}
          </p>
        )}
      </div>
    </Panel>
  );
}
