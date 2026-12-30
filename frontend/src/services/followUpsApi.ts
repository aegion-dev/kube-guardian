import type { FollowUp, FollowUpEntry, FollowUpWanted } from '../types/followUps';
import { apiClient } from './api';

export interface WorkloadRef { ns: string; kind: string; name: string }

/** Who sees to a finding, until when, and what was said about it. */
export interface FollowUpsApi {
  /** `tickets`: one can be created. An older Broker does not say. */
  all(namespace?: string): Promise<{ items: FollowUp[]; truncated: boolean; tickets?: boolean }>;
  of(w: WorkloadRef): Promise<{ items: FollowUp[]; tickets?: boolean }>;
  entries(w: WorkloadRef, findingId: string): Promise<FollowUpEntry[]>;
  set(w: WorkloadRef, want: FollowUpWanted): Promise<FollowUp>;
  comment(w: WorkloadRef, findingId: string, text: string): Promise<FollowUp>;
  ticket(w: WorkloadRef, findingId: string): Promise<FollowUp>;
}

/** The Broker is from before this. */
export class NoFollowUps extends Error {}

export async function call<T>(method: string, path: string, body?: unknown, what = 'follow-ups'): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${(apiClient.baseURL ?? '/api').replace(/\/$/, '')}${path}`, {
      method,
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      credentials: 'same-origin',
      cache: 'no-store',
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20_000),
    });
  } catch {
    throw new Error(method === 'GET' ? 'Could not reach the Broker.' : 'No answer. It may have been saved all the same: reload before you try again.');
  }
  const text = await res.text();
  if (res.ok) return JSON.parse(text) as T;
  let message = text.trim();
  let coded = false;
  try {
    const m = JSON.parse(text) as { message?: unknown };
    if (typeof m.message === 'string') { message = m.message; coded = true; }
  } catch { /* it is plain text */ }
  if (res.status === 404 && !coded) throw new NoFollowUps(`This Broker does not have ${what} yet. Upgrade it.`);
  if (res.status === 401) throw new Error('You are signed out, or the UI and the Broker do not have the same token for this.');
  throw new Error(message || `The Broker answered ${res.status}.`);
}

const at = (w: WorkloadRef) => `/workloads/${encodeURIComponent(w.ns)}/${encodeURIComponent(w.kind)}/${encodeURIComponent(w.name)}/follow-ups`;

export const followUpsApi: FollowUpsApi = {
  all: (ns) => call('GET', `/follow-ups${ns ? `?namespace=${encodeURIComponent(ns)}` : ''}`),
  of: (w) => call('GET', at(w)),
  entries: async (w, id) => (await call<{ items: FollowUpEntry[] }>('GET', `${at(w)}/comments?findingId=${encodeURIComponent(id)}`)).items,
  set: async (w, want) => (await call<{ item: FollowUp }>('PUT', at(w), want)).item,
  comment: async (w, findingId, text) => (await call<{ item: FollowUp }>('POST', `${at(w)}/comments`, { findingId, text })).item,
  ticket: async (w, findingId) => (await call<{ item: FollowUp }>('POST', `${at(w)}/ticket`, { findingId })).item,
};
