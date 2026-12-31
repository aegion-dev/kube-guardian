import { useEffect, useState } from 'react';
import { AlertTriangle, Check, Copy, Download } from 'lucide-react';
import api from '../services/api';
import type { AuditPolicies, AuditPolicy } from '../types/auditPolicies';
import { copyText } from '../utils/clipboard';
import { downloadText } from '../utils/downloadText';
import { Modal } from './ui/Modal';
import { Button } from './ui/Button';
import { EmptyState } from './ui/EmptyState';
import { SectionSkeleton } from './Profile/parts';

/** As the verdicts name a policy. */
const keyOf = (p: Pick<AuditPolicy, 'namespace' | 'name'>) => (p.namespace ? `${p.namespace}/${p.name}` : p.name);

const failure = (error: unknown): string => {
  const status = (error as { response?: { status?: number } } | null)?.response?.status;
  if (status === 404) return 'The Broker is older than 1.21.0 (chart 1.30.0) and does not list audit policies.';
  if (status === 401 || status === 403) return 'You may not read audit policies.';
  return `The audit policies could not be read: ${error instanceof Error ? error.message : 'unknown error'}`;
};

/**
 * An audit policy as the NetworkPolicy that enforces it: the same rules, under
 * the kind the network plugin acts on. A cluster policy is one for each
 * namespace it is about. Nothing is applied from here.
 */
export function AuditPolicyExport({
  selected,
  denied,
  denialsPartial,
  onClose,
}: {
  /** The policy to start with, as `namespace/name`, or `name` for a cluster policy. */
  selected: string;
  /** Loaded would-deny verdicts of each policy. */
  denied: ReadonlyMap<string, number>;
  /** Not every verdict there is was loaded. */
  denialsPartial: boolean;
  onClose: () => void;
}) {
  const [answer, setAnswer] = useState<AuditPolicies | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [chosen, setChosen] = useState(selected);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let current = true;
    api.getAuditPolicies().then(
      (a) => current && setAnswer(a),
      (e: unknown) => current && setError(failure(e)),
    );
    return () => {
      current = false;
    };
  }, []);

  const policies = answer?.policies ?? [];
  const policy = policies.find((p) => keyOf(p) === chosen) ?? policies[0];
  const text = policy?.documents.map((d) => d.yaml).join('---\n') ?? '';
  const replaced = policy?.documents.filter((d) => d.replaces).map((d) => d.namespace) ?? [];
  const wouldDeny = policy ? (denied.get(keyOf(policy)) ?? 0) : 0;
  const unavailable = error ?? (answer && !answer.available ? `The audit policies could not be read: ${answer.reason ?? 'unknown reason'}` : null);

  return (
    <Modal
      isOpen
      onClose={onClose}
      size="lg"
      title="Enforce an audit policy"
      subtitle="The same rules as a NetworkPolicy. kguardian never applies anything: review, commit and apply it yourself."
      className="h-[85vh]"
      contentClassName="flex-1 min-h-0 overflow-y-auto"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose}>Close</Button>
          <Button
            variant="secondary"
            size="sm"
            leftIcon={copied ? Check : Copy}
            disabled={!text}
            onClick={async () => {
              if (await copyText(text)) {
                setCopied(true);
                setTimeout(() => setCopied(false), 2000);
              }
            }}
          >
            {copied ? 'Copied' : 'Copy YAML'}
          </Button>
          <Button
            variant="primary"
            size="sm"
            leftIcon={Download}
            disabled={!text}
            onClick={() => policy && downloadText(`${keyOf(policy).replace('/', '-')}-networkpolicy.yaml`, text)}
          >
            Download YAML
          </Button>
        </>
      }
    >
      <div className="space-y-4 px-4 py-4 sm:px-5">
        {unavailable ? (
          <p role="alert" className="text-sm text-hubble-error">{unavailable}</p>
        ) : !answer ? (
          <SectionSkeleton />
        ) : !policy ? (
          <EmptyState
            icon={AlertTriangle}
            title="No audit policies"
            description="Export a policy from the Policy Builder as an AuditNetworkPolicy and apply it. It is listed here from then on."
          />
        ) : (
          <>
            <label className="block text-xs font-medium text-secondary">
              Audit policy
              <select
                value={keyOf(policy)}
                onChange={(e) => {
                  setChosen(e.target.value);
                  setCopied(false);
                }}
                className="mt-1 block w-full rounded border border-hubble-border bg-hubble-card px-2 py-1.5 text-sm text-primary"
              >
                {policies.map((p) => (
                  <option key={`${p.kind}/${keyOf(p)}`} value={keyOf(p)}>
                    {keyOf(p)}{p.namespace ? '' : ' (cluster policy)'}
                  </option>
                ))}
              </select>
            </label>
            {wouldDeny > 0 && (
              <Warning>
                {denialsPartial ? 'At least ' : ''}{wouldDeny} observed {wouldDeny === 1 ? 'connection' : 'connections'} would have been denied.
                They are blocked once this is applied. Look at them before you do.
              </Warning>
            )}
            {replaced.length > 0 && (
              <Warning>
                There is a NetworkPolicy named {policy.name} in {replaced.join(', ')} already. Applying this one overwrites it.
              </Warning>
            )}
            {policy.problem && <Warning>There is nothing to export: {policy.problem}.</Warning>}
            {!policy.namespace && policy.documents.length > 0 && (
              <p className="text-xs text-tertiary">
                A NetworkPolicy is about one namespace, so there is one for each of the {policy.documents.length} this policy is about now.
                Namespaces created later are not covered.
              </p>
            )}
            {text && (
              <pre className="overflow-x-auto rounded border border-hubble-border bg-hubble-darker p-3 text-xs text-secondary">{text}</pre>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}

function Warning({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-2 text-xs text-hubble-warning">
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}
