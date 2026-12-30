import { ACTIVE_CLUSTER, LOCAL_CLUSTER } from '../services/cluster';
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

/**
 * What the signed-in person's roles allow, as the UI's server says
 * (GET /access.json, roles.ts). The server refuses the rest itself. This only
 * keeps the page from offering it.
 */
export type Access =
  | { state: 'loading' }
  /** No roles are set up: everyone who reaches the UI sees all of it. */
  | { state: 'off' }
  /** Not found out, or no answer. With roles, the server refuses everything meanwhile. */
  | { state: 'unknown' }
  | { state: 'on'; signedIn: boolean; user?: string; roles: string[]; assistant: boolean; accessLog: boolean; apiKeys: boolean; editRoles: boolean; followUps: boolean | string[]; approveExceptions: boolean | string[]; namespaces: Record<string, string[]> };

const RECHECK_MS = 60_000;

const AccessContext = createContext<Access>({ state: 'off' });

const where = (v: unknown): boolean | string[] => v === true || (Array.isArray(v) && v.filter((n): n is string => typeof n === 'string'));

function parse(body: object): Access {
  const { enabled, signedIn, user, roles, assistant, accessLog, apiKeys, editRoles, followUps, approveExceptions, namespaces } = body as Record<string, unknown>;
  if (enabled !== true) return { state: 'off' };
  return {
    state: 'on',
    signedIn: signedIn === true,
    user: typeof user === 'string' ? user : undefined,
    roles: Array.isArray(roles) ? roles.filter((r): r is string => typeof r === 'string') : [],
    assistant: assistant === true,
    accessLog: accessLog === true,
    apiKeys: apiKeys === true,
    editRoles: editRoles === true,
    // In these namespaces, or in all.
    followUps: where(followUps),
    approveExceptions: where(approveExceptions),
    // By cluster id; one that is not in it is shown whole.
    namespaces: namespaces && typeof namespaces === 'object' ? (namespaces as Record<string, string[]>) : {},
  };
}

export function AccessProvider({ children }: { children: ReactNode }) {
  const [access, setAccess] = useState<Access>({ state: 'loading' });
  useEffect(() => {
    let gone = false;
    const read = (first: boolean) => fetch('/access.json', { headers: { Accept: 'application/json' } })
      // A server without roles has no such page: 404, or the app's own page.
      // Any other failure says nothing about roles.
      .then(async (r): Promise<Access> => {
        if (r.status === 404) return { state: 'off' };
        if (!r.ok) return { state: 'unknown' };
        const body: unknown = await r.json().catch(() => null);
        if (body && typeof body === 'object') return parse(body);
        // The app's own page, or later the sign-in page of a proxy.
        return { state: first ? 'off' : 'unknown' };
      })
      .catch((): Access => ({ state: 'unknown' }))
      .then((a) => {
        if (gone) return;
        setAccess((was) => {
          // A page that is open keeps what it knows through a failure.
          if (a.state === 'unknown' && was.state !== 'loading') return was;
          return JSON.stringify(a) === JSON.stringify(was) ? was : a;
        });
      });
    void read(true);
    // Someone's groups can change while the page is open. The server goes by the
    // new ones at once; what the page says about them has to follow.
    const timer = setInterval(() => void read(false), RECHECK_MS);
    return () => { gone = true; clearInterval(timer); };
  }, []);
  return <AccessContext.Provider value={access}>{children}</AccessContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export const useAccess = (): Access => useContext(AccessContext);

/** The namespaces of a cluster this person may see, or null for all of them. */
// eslint-disable-next-line react-refresh/only-export-components
export const limitIn = (access: Access, clusterId: string): readonly string[] | null =>
  (access.state === 'on' && Object.hasOwn(access.namespaces, clusterId) ? access.namespaces[clusterId] : null);

/** Whether this person may set owners and comment on findings there. Only in the cluster the UI runs in. */
// eslint-disable-next-line react-refresh/only-export-components
export const mayFollowUpIn = (access: Access, clusterId: string, namespace: string): boolean => mayIn(access, clusterId, 'followUps', namespace);

/** The same for asking for an exception (`followUps`) and deciding on one. A node is in no namespace (null): that takes the right in all of them. */
// eslint-disable-next-line react-refresh/only-export-components
export const mayIn = (access: Access, clusterId: string, right: 'followUps' | 'approveExceptions', namespace: string | null): boolean => {
  if (clusterId !== LOCAL_CLUSTER || access.state !== 'on') return false;
  const at = access[right];
  return at === true || (Array.isArray(at) && namespace !== null && at.includes(namespace));
};

/** Whether the pod and Service listings of this page's cluster are those of some namespaces only. */
// eslint-disable-next-line react-refresh/only-export-components
export const useListingsArePartial = (): boolean => limitIn(useAccess(), ACTIVE_CLUSTER) !== null;
