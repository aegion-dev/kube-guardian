import type { ReactNode } from 'react';
import { useAccess } from '../contexts/AccessContext';
import { useCluster } from '../contexts/ClusterContext';
import { clusterHref } from '../services/cluster';

/** In place of the app when the address names a cluster this kguardian does not show. */
export function ClusterGate({ children }: { children: ReactNode }) {
  const { settled, unknownCluster, activeCluster, clusters } = useCluster();
  const roles = useAccess().state === 'on';
  // Until then this may be a cluster the person's role leaves out.
  if (roles && !settled) return null;
  if (!unknownCluster) return children;
  return (
    <main className="flex h-screen items-center justify-center bg-hubble-darker p-6">
      <div className="max-w-md space-y-3 rounded-lg border border-hubble-border bg-hubble-card p-5 text-sm">
        <h1 className="font-semibold text-primary">There is no cluster <span className="font-mono [overflow-wrap:anywhere]">{activeCluster.id}</span> here</h1>
        <p className="text-secondary">{roles
          ? 'It may have been removed from this kguardian, or your role does not include it. Open one of these instead:'
          : 'The link may be old, or the cluster was removed from this kguardian. Open one of these instead:'}</p>
        <ul className="space-y-1">
          {clusters.map((c) => (
            <li key={c.id}><a className="text-accent-fg hover:underline" href={clusterHref(c.id)}>{c.name}</a></li>
          ))}
        </ul>
      </div>
    </main>
  );
}
