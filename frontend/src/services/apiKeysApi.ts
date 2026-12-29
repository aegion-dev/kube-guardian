import type { ApiKey, ApiKeyList, NewApiKey } from '../types/apiKeys';
import { apiClient } from './api';

/** Makes, lists and revokes API keys. Not cached anywhere: an answer can hold a key. */
export interface ApiKeysApi {
  list(): Promise<ApiKeyList>;
  make(want: NewApiKey): Promise<{ item: ApiKey; key: string }>;
  revoke(id: number): Promise<void>;
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${(apiClient.baseURL ?? '/api').replace(/\/$/, '')}/api-keys${path}`, {
      method,
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      credentials: 'same-origin',
      cache: 'no-store',
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20_000),
    });
  } catch {
    throw new Error(method === 'POST'
      ? 'No answer. The key may have been made all the same: look at the list, and revoke it if it is there, as nobody has seen it.'
      : 'Could not reach the Broker.');
  }
  const text = await res.text();
  if (res.ok) return JSON.parse(text) as T;
  if (res.status === 401) throw new Error('You are signed out, or the UI and the Broker do not have the same token for this.');
  if (res.status === 404 && method === 'GET') throw new Error('This Broker has no API keys. Upgrade it.');
  let message = text.trim();
  try {
    const m = (JSON.parse(text) as { error?: { message?: unknown } | string; message?: unknown });
    const found = typeof m.error === 'object' ? m.error?.message : (m.message ?? m.error);
    if (typeof found === 'string') message = found;
  } catch { /* it is plain text */ }
  throw new Error(message || `The Broker answered ${res.status}.`);
}

export const apiKeysApi: ApiKeysApi = {
  list: () => call('GET', ''),
  make: (want) => call('POST', '', want),
  revoke: async (id) => { await call('DELETE', `/${id}`); },
};
