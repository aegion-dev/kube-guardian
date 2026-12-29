import type { WayInScope } from './profile';

export type GainKind = 'permissions' | 'node' | 'secrets';

/** Whether a way in, a vulnerability and something to gain come together (contract section 2.15). */
export interface AttackPath {
  /** `exposed`: a way in and a vulnerability, with nothing found to gain beyond the workload. */
  state: 'path' | 'exposed' | 'none' | 'unknown';
  scope: WayInScope | null;
  /** Vulnerabilities known or likely to be exploited; null when no running image was scanned. */
  exploitable: number | null;
  /** `unrated`: scanned, but by nothing that says which vulnerabilities are exploited. */
  scan: 'complete' | 'partial' | 'unrated' | 'missing' | 'unread';
  gains: { kind: GainKind; findingId: string; title: string }[];
  /** Gains that nobody looked for, or not everywhere. */
  notJudged: GainKind[];
  /** Why it is unknown. */
  reason: string;
  /** What could make a step that was found different from what it says. */
  doubts: string[];
}

/** `GET /attack-paths`: the workloads with a path, worst first. */
export interface AttackPaths {
  items: { namespace: string; kind: string; name: string; attackPath: AttackPath; computedAt: string }[];
  /**
   * Over every running workload. `exposedNotJudged`: exposed, but not every gain was looked for.
   * `notReported`: nobody said how it can be reached, or it was not worked out yet.
   */
  counts: { path: number; exposed: number; exposedNotJudged: number; none: number; unknown: number; notReported: number };
}
