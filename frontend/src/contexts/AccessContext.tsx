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
  /** The server could not find out who is asking, and refuses everything meanwhile. */
  | { state: 'unknown' }
  | { state: 'on'; signedIn: boolean; user?: string; roles: string[]; assistant: boolean };

const AccessContext = createContext<Access>({ state: 'off' });

function parse(body: unknown): Access {
  if (!body || typeof body !== 'object') return { state: 'off' };
  const { enabled, signedIn, user, roles, assistant } = body as Record<string, unknown>;
  if (enabled !== true) return { state: 'off' };
  return {
    state: 'on',
    signedIn: signedIn === true,
    user: typeof user === 'string' ? user : undefined,
    roles: Array.isArray(roles) ? roles.filter((r): r is string => typeof r === 'string') : [],
    assistant: assistant === true,
  };
}

export function AccessProvider({ children }: { children: ReactNode }) {
  const [access, setAccess] = useState<Access>({ state: 'loading' });
  useEffect(() => {
    let gone = false;
    fetch('/access.json', { headers: { Accept: 'application/json' } })
      // 503 is this server saying it could not check. Anything else that is
      // not an answer is a server without roles.
      .then(async (r): Promise<Access> => (r.status === 503 ? { state: 'unknown' } : r.ok ? parse(await r.json()) : { state: 'off' }))
      .catch((): Access => ({ state: 'off' }))
      .then((a) => { if (!gone) setAccess(a); });
    return () => { gone = true; };
  }, []);
  return <AccessContext.Provider value={access}>{children}</AccessContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export const useAccess = (): Access => useContext(AccessContext);
