import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ACTIVE_CLUSTER, LOCAL_CLUSTER, clusterHref, isClusterId } from '../services/cluster';

export interface Cluster {
  id: string;
  name: string;
}

// The cluster this UI runs in, until the server has said how it is called. In
// a tool people use to decide what traffic is legitimate, data under the wrong
// cluster's name is worse than none, so nothing is listed that the server did
// not name, and the active cluster is never swapped for another one.
const LOCAL: Cluster = { id: LOCAL_CLUSTER, name: 'Primary' };

interface ClusterContextValue {
  /** The server has said which clusters there are, or will not. */
  settled: boolean;
  clusters: Cluster[];
  activeCluster: Cluster;
  setActiveClusterId: (id: string) => void;
  /** True once more than one cluster is registered (drives switcher UI). */
  isMultiCluster: boolean;
  /** The address names a cluster the server does not have, or not for this person. */
  unknownCluster: boolean;
}

const ClusterContext = createContext<ClusterContextValue | undefined>(undefined);

function parse(body: unknown): Cluster[] | null {
  // The local one can be missing: someone's role may leave it out.
  if (!Array.isArray(body) || !isClusterId(body[0]?.id)) return null;
  return body.filter((c) => typeof c?.id === 'string' && typeof c?.name === 'string').map(({ id, name }) => ({ id, name }));
}

function switchTo(id: string) {
  // The same view over there (the overview is the same everywhere), but none of this cluster's namespaces or pods.
  const view = window.location.hash.split('?')[0].replace(/^#\/?(workload|clusters)$/, '#/workloads');
  window.location.assign(clusterHref(id, view));
}

export function ClusterProvider({ children }: { children: ReactNode }) {
  const [listed, setListed] = useState<Cluster[] | null>(null);
  const [settled, setSettled] = useState(false);

  useEffect(() => {
    let gone = false;
    fetch('/clusters.json', { headers: { Accept: 'application/json' } })
      .then((r) => (r.ok ? r.json() : null))
      .then((body) => {
        if (gone) return;
        const list = parse(body);
        // The plain address means the local cluster. For someone whose role
        // leaves that out, it is the first one they have.
        if (list && !list.some((c) => c.id === LOCAL_CLUSTER) && !new URLSearchParams(window.location.search).has('cluster')) {
          window.location.replace(clusterHref(list[0].id, window.location.hash));
          return;
        }
        setListed(list);
        setSettled(true);
      })
      .catch(() => { if (!gone) setSettled(true); /* an older server: the one cluster */ });
    return () => { gone = true; };
  }, []);

  const value = useMemo<ClusterContextValue>(() => {
    const clusters = listed ?? [LOCAL];
    const found = clusters.find((c) => c.id === ACTIVE_CLUSTER);
    return {
      settled,
      clusters,
      activeCluster: found ?? { id: ACTIVE_CLUSTER, name: ACTIVE_CLUSTER },
      setActiveClusterId: (id) => { if (id !== ACTIVE_CLUSTER) switchTo(id); },
      isMultiCluster: clusters.length > 1,
      unknownCluster: !isClusterId(ACTIVE_CLUSTER) || (listed !== null && !found),
    };
  }, [listed, settled]);

  return <ClusterContext.Provider value={value}>{children}</ClusterContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useCluster(): ClusterContextValue {
  const ctx = useContext(ClusterContext);
  if (!ctx) throw new Error('useCluster must be used within a ClusterProvider');
  return ctx;
}
