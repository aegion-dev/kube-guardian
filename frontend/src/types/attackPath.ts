import type { WayInScope } from './profile';

export type GainKind = 'permissions' | 'node' | 'secrets';

/** Whether a way in, a vulnerability and something to gain come together (contract section 2.15). */
export interface AttackPath {
  /** `exposed`: a way in and a vulnerability, with nothing found to gain beyond the workload. */
  state: 'path' | 'exposed' | 'none' | 'unknown';
  scope: WayInScope | null;
  /** Vulnerabilities known or likely to be exploited; null when no running image was scanned. */
  exploitable: number | null;
  gains: { kind: GainKind; findingId: string; title: string }[];
  /** Gains that nobody looked for, or not everywhere. */
  notJudged: GainKind[];
  /** Why it is unknown. */
  reason: string;
}

/** `GET /attack-paths`: the workloads with a path, worst first. */
export interface AttackPaths {
  items: { namespace: string; kind: string; name: string; attackPath: AttackPath; computedAt: string }[];
  /** Over every running workload; `notReported` where nobody said how it can be reached. */
  counts: { path: number; exposed: number; none: number; unknown: number; notReported: number };
}
