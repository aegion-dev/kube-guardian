import type { RoleList, RoleRule } from '../types/roles';

/** Roles, from the UI's own server (madeRoles.ts), which checks and applies them. */
export interface RolesApi {
  list(): Promise<RoleList>;
  save(role: RoleRule, was?: number): Promise<void>;
  remove(name: string, was: number): Promise<void>;
}

async function call(method: string, query = '', body?: unknown): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(`/roles.json${query}`, {
      method,
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      credentials: 'same-origin',
      cache: 'no-store',
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new Error(method === 'GET' ? 'Could not reach the UI server.' : 'No answer. The change may have been made all the same: look at the list.');
  }
  const text = await res.text();
  if (res.ok) return JSON.parse(text);
  if (res.status === 401) throw new Error('You are signed out. Reload the page.');
  throw new Error(text.trim() || `The UI server answered ${res.status}.`);
}

export const rolesApi: RolesApi = {
  list: async () => (await call('GET')) as RoleList,
  save: async (role, was) => { await call('PUT', `?name=${encodeURIComponent(role.name)}`, { role, was }); },
  remove: async (name, was) => { await call('DELETE', `?name=${encodeURIComponent(name)}&was=${was}`); },
};
