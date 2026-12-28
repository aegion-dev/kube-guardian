import type { ComplianceReport, ControlStatus } from '../types/compliance';
import type { PostureStatus, WorkloadListPage } from '../types/profile';
import type { NodeStatusResponse } from './nodeReporting';

/** Part of a cluster's answer, or why there is none. Never a zero in its place. */
export type Part<T> = { ok: true; value: T } | { ok: false; why: string };

export interface FleetWorkloads {
  total: number;
  /** false: the list was longer than was read, so every number is a minimum. */
  complete: boolean;
  posture: Record<PostureStatus, number>;
  /** Without a computed profile, so nothing is known of them. */
  notComputed: number;
  critical: number;
  high: number;
}

export interface FleetFramework {
  id: string;
  name: string;
  summary: Record<ControlStatus, number>;
}

export interface FleetCluster {
  version: Part<string>;
  nodes: Part<{ total: number; silent: number }>;
  workloads: Part<FleetWorkloads>;
  frameworks: Part<{ list: FleetFramework[]; complete: boolean }>;
}

export type FleetGet = (url: string) => Promise<unknown>;

const TIMEOUT_MS = 20_000;
const PAGE = 500;
const MAX_PAGES = 10;

class HttpError extends Error {}

const defaultGet: FleetGet = async (url) => {
  const r = await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (r.ok) return r.json();
  if (r.status === 401 || r.status === 403) throw new HttpError('the Broker refused the token');
  if (r.status === 404) throw new HttpError('this Broker is too old for it');
  if (r.status === 502 || r.status === 504) throw new HttpError('could not reach the Broker');
  if (r.status === 503) throw new HttpError('the Broker is busy');
  throw new HttpError(`the Broker answered ${r.status}`);
};

function why(e: unknown): string {
  if (e instanceof HttpError) return e.message;
  if (e instanceof Error && (e.name === 'TimeoutError' || e.name === 'AbortError')) return 'no answer in time';
  if (e instanceof TypeError && /fetch/i.test(e.message)) return 'could not reach the Broker';
  return 'the answer could not be read';
}

const part = <T>(p: Promise<T>): Promise<Part<T>> => p.then((value) => ({ ok: true as const, value }), (e) => ({ ok: false as const, why: why(e) }));

/** A count from another cluster: a number, or the answer is not one we know. */
function count(v: unknown): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new Error('not a count');
  return v;
}

async function workloads(base: string, get: FleetGet): Promise<FleetWorkloads> {
  const out: FleetWorkloads = { total: 0, complete: true, posture: { risk: 0, warn: 0, ok: 0, unknown: 0 }, notComputed: 0, critical: 0, high: 0 };
  let after: string | null = null;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = (await get(`${base}/workloads?limit=${PAGE}${after ? `&after=${encodeURIComponent(after)}` : ''}`)) as WorkloadListPage;
    for (const w of page.items) {
      out.total += 1;
      if (w.computedAt === null) {
        out.notComputed += 1;
        continue;
      }
      const s = w.posture.status;
      out.posture[Object.hasOwn(out.posture, s) ? s : 'unknown'] += 1;
      out.critical += count(w.findingCounts.critical);
      out.high += count(w.findingCounts.high);
    }
    after = page.nextAfter;
    if (!after) return out;
  }
  return { ...out, complete: false };
}

export function loadFleetCluster(base: string, get: FleetGet = defaultGet): Promise<FleetCluster> {
  return Promise.all([
    part(get(`${base}/version`).then((v) => {
      const { chart, broker } = v as { chart?: string | null; broker?: string };
      const text = (chart !== 'unknown' && chart) || (broker && `Broker ${broker}`);
      if (!text) throw new Error('no version');
      return String(text);
    })),
    part(get(`${base}/node/status`).then((v) => {
      const { nodes } = v as NodeStatusResponse;
      return { total: nodes.length, silent: nodes.filter((n) => n.stale).length };
    })),
    part(workloads(base, get)),
    part(get(`${base}/compliance`).then((v) => {
      const r = v as ComplianceReport;
      return {
        complete: !r.workloads.truncated,
        list: r.frameworks.map((f) => ({
          id: String(f.id), name: String(f.name),
          summary: {
            failing: count(f.summary.failing), unknown: count(f.summary.unknown),
            accepted: count(f.summary.accepted), passing: count(f.summary.passing),
          },
        })),
      };
    })),
  ]).then(([version, nodes, workloadsPart, frameworks]) => ({ version, nodes, workloads: workloadsPart, frameworks }));
}
