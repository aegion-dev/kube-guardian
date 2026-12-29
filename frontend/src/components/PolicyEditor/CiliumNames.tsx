import { useState } from 'react';
import type { CiliumEgressRule, CiliumNetworkPolicy } from '../../types/ciliumPolicy';
import { allowsDns, otherDns, trustsDns, usesNames, type NameOffer } from '../../utils/ciliumNames';

interface Props {
  policy: CiliumNetworkPolicy;
  offers: NameOffer[] | 'no_dns';
  /** Whether kguardian saw every lookup it could. */
  complete: boolean;
  onUse: (names: ReadonlySet<string>) => void;
  onTrust: (ruleId: string, trust: boolean) => void;
}

const peersOf = (r: CiliumEgressRule) =>
  [...(r.toCIDR ?? []), ...(r.toEntities ?? []), ...(r.toEndpoints ?? []).map((e) => Object.entries(e.matchLabels).map(([k, v]) => `${k}=${v}`).join(' ') || 'every pod in this namespace')].join(', ');

/** Offers names in place of addresses, and says what a policy with names needs. */
export function CiliumNames({ policy, offers, complete, onUse, onTrust }: Props) {
  // None beforehand: a program that was broken into can look up a name of the
  // attacker's that leads to an address the workload uses.
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const inUse = usesNames(policy);
  if (offers.length === 0 && !inUse) return null;
  const list = offers === 'no_dns' ? [] : offers;
  const chosen = new Set(list.map((o) => o.name).filter((n) => picked.has(n)));
  const servers = otherDns(policy);
  return (
    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border space-y-2 text-xs text-secondary">
      <h3 className="text-sm font-semibold text-primary">DNS names</h3>
      {inUse && (allowsDns(policy) ? (
        <p>Restart the pods after you apply this policy. Cilium allows a name only once it has seen the pod look it up.</p>
      ) : (
        <p className="text-hubble-warning">No rule here is for a DNS server you trust, so Cilium cannot see where the names lead and the pods cannot reach them.</p>
      ))}
      {offers === 'no_dns' && !inUse && (
        <p>kguardian knows names for some of these addresses. To use them the policy needs an egress rule for a DNS server you trust, so that Cilium can see where the names lead.</p>
      )}
      {servers.length > 0 && (
        <fieldset className="space-y-1.5">
          <legend className="mb-1">
            kguardian does not know these DNS servers as the cluster&apos;s own. Their answers decide which addresses a name allows, so tick only those you run or trust.
          </legend>
          {servers.map((r) => (
            <label key={r.id} className="flex items-start gap-2 cursor-pointer">
              <input type="checkbox" className="mt-0.5" checked={trustsDns(r)} onChange={(e) => onTrust(r.id, e.target.checked)} />
              <span className="min-w-0 font-mono text-primary [overflow-wrap:anywhere]">{peersOf(r)}</span>
            </label>
          ))}
        </fieldset>
      )}
      {list.length > 0 && (
        <>
          <p>
            The workload looked these names up. A name still works when its address changes, but it allows every address its owner points it to.
            Pick only names you know.
          </p>
          {!complete && <p className="text-hubble-warning">kguardian missed some lookups, so other names may have led to these addresses too.</p>}
          <ul className="max-h-60 overflow-y-auto space-y-1.5">
            {list.map((o) => (
              <li key={o.name}>
                <label className="flex items-start gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={picked.has(o.name)}
                    onChange={(e) => setPicked(e.target.checked ? new Set([...picked, o.name]) : new Set([...picked].filter((n) => n !== o.name)))}
                  />
                  <span className="min-w-0 [overflow-wrap:anywhere]">
                    <span className="font-mono text-primary">{o.name}</span>
                    <span className="font-mono text-tertiary"> {o.addresses.join(' ')}</span>
                    {!o.sole && <span className="text-tertiary"> (other names led there too)</span>}
                  </span>
                </label>
              </li>
            ))}
          </ul>
          <button
            onClick={() => onUse(chosen)}
            disabled={chosen.size === 0}
            className="px-3 py-1 bg-hubble-accent text-white rounded text-xs hover:bg-hubble-accent-hover transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            Use names instead
          </button>
        </>
      )}
    </div>
  );
}
