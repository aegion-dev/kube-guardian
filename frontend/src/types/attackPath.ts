import type { WayInScope } from './profile';

export type GainKind = 'permissions' | 'node' | 'secrets';

/** A workload that connects to this one, and that an attacker from outside could get into. */
export interface AttackVia {
  /** Null, like `kind` and `name`, when it is in a namespace the reader may not see. */
  namespace: string | null;
  kind: string | null;
  name: string | null;
  scope: WayInScope;
  /** Where it connects to, such as `TCP/5432`. */
  ports: string[];
}

/** Whether a way in, a vulnerability and something to gain come together (contract section 2.15). */
export interface AttackPath {
  /**
   * `exposed`: a way in and a vulnerability, with nothing found to gain beyond the workload.
   * `through`: no way in of its own is known, but one through a workload that connects to it.
   */
  state: 'path' | 'through' | 'exposed' | 'none' | 'unknown';
  /** The first few of `throughTotal`, widest way in first. Absent from an older Broker, like the next two. */
  through?: AttackVia[];
  throughTotal?: number;
  /** Why there may be more of them; empty when each was judged. */
  throughGap?: string;
  /** It is known to have no way in of its own. */
  noWayIn?: boolean;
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
  counts: { path: number; through?: number; exposed: number; exposedNotJudged: number; none: number; unknown: number; notReported: number };
}
