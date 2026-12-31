import { useState } from 'react';
import { Download } from 'lucide-react';
import { vulnApi as defaultApi, vulnErrorMessage, type VulnApi } from '../../services/vulnApi';
import { downloadText } from '../../utils/downloadText';
import { Button } from '../ui/Button';

/** Everything the Broker can generate for a workload, in one file. In audit mode: applied as it is, it blocks nothing. */
export function BundleExport({ namespace, kind, name, api = defaultApi }: { namespace: string; kind: string; name: string; api?: Pick<VulnApi, 'workloadBundle'> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        leftIcon={Download}
        disabled={busy}
        title="Network and seccomp policy, security context, admission policy, SBOM and VEX draft in one YAML file. In audit mode: it blocks nothing."
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            downloadText(`${namespace}-${name}-bundle.yaml`, await api.workloadBundle(namespace, kind, name));
          } catch (e) {
            setError(vulnErrorMessage(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? 'Generating…' : 'Download bundle'}
      </Button>
      {error && <p role="alert" className="text-xs text-hubble-error">{error}</p>}
    </>
  );
}
