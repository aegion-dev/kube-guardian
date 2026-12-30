import type { Setup } from '../types/setup';
import { apiClient } from './api';

export class NoSetup extends Error {}

export async function readSetup(): Promise<Setup> {
  let res: Response;
  try {
    res = await fetch(`${(apiClient.baseURL ?? '/api').replace(/\/$/, '')}/setup`, {
      headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(20_000),
    });
  } catch {
    throw new Error('Could not reach the Broker.');
  }
  if (res.status === 404) throw new NoSetup('This Broker cannot say yet. Upgrade it.');
  if (res.status === 401) throw new Error('You are signed out, or the UI and the Broker do not have the same token.');
  if (!res.ok) throw new Error((await res.text()).trim().slice(0, 300) || `The Broker answered ${res.status}.`);
  return (await res.json()) as Setup;
}
