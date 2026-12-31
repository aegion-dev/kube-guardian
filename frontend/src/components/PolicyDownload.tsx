import { useRef, useState } from 'react';
import { AlertTriangle, Download } from 'lucide-react';
import type { PolicyWorkload } from './NetworkPolicyEditor';
import { NETWORK_EXPORT_FORMATS, type NetworkExportFormat } from '../hooks/policyEditor/usePolicyExport';
import { policyReadFailure } from '../utils/brokerPolicy';
import { policiesOf, type PolicyFile } from '../utils/policyDownload';
import { downloadText } from '../utils/downloadText';
import { Button } from './ui/Button';

/** The policies of every listed workload in one file, for a repository. */
export function PolicyDownload({ workloads, cilium }: { workloads: PolicyWorkload[]; cilium: boolean }) {
  const [format, setFormat] = useState<NetworkExportFormat>('audit');
  const [done, setDone] = useState<number | null>(null);
  const [result, setResult] = useState<PolicyFile | null>(null);
  const [error, setError] = useState<string | null>(null);
  const busy = useRef(false);

  const run = async () => {
    if (busy.current) return;
    busy.current = true;
    setResult(null);
    setError(null);
    setDone(0);
    try {
      const file = await policiesOf(workloads, format, setDone);
      if (file.count > 0) {
        const in_ = new Set(workloads.map((w) => w.pod.pod_namespace ?? 'default'));
        downloadText(`${in_.size === 1 ? [...in_][0] : 'cluster'}-${format}-policies.yaml`, file.text);
      }
      setResult(file);
    } catch (e) {
      setError(policyReadFailure(e));
    } finally {
      busy.current = false;
      setDone(null);
    }
  };

  return (
    <div className="shrink-0 border-t border-hubble-border px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2 text-xs text-secondary">
          All {workloads.length} listed as
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value as NetworkExportFormat)}
            disabled={done !== null}
            className="rounded border border-hubble-border bg-hubble-card px-2 py-1 text-xs text-primary"
          >
            {NETWORK_EXPORT_FORMATS.filter((f) => cilium || !f.requiresCilium).map((f) => (
              <option key={f.id} value={f.id}>{f.label}</option>
            ))}
          </select>
        </label>
        <Button variant="secondary" size="sm" leftIcon={Download} disabled={done !== null || workloads.length === 0} onClick={() => void run()}>
          {done === null ? 'Download one file' : `Reading ${done} of ${workloads.length}`}
        </Button>
      </div>
      {error && <p role="alert" className="mt-2 text-xs text-hubble-error">{error}</p>}
      {result && (
        <div role="status" className="mt-2 text-xs text-secondary">
          {result.count} {result.count === 1 ? 'policy' : 'policies'} written. {format === 'audit' ? 'They block nothing.' : 'They are enforced once applied: review them first.'}
          {result.text.includes('--server-side') && (
            <p className="mt-1 text-hubble-warning">A policy in it is too large for a plain kubectl apply. Use <code>kubectl apply --server-side</code>; the file says which one and how to make it shorter.</p>
          )}
          {result.left.length > 0 && (
            <details className="mt-1 text-hubble-warning">
              <summary className="cursor-pointer">
                <AlertTriangle className="mr-1 inline h-3 w-3" />
                {result.left.length} left out
              </summary>
              <ul className="mt-1 max-h-32 space-y-0.5 overflow-y-auto">
                {result.left.map((l) => (
                  <li key={l.name}>{l.name}: {l.why}</li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
    </div>
  );
}
