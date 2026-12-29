/** `GET /resources/recommendations` (broker/src/right_sizing.rs). */

/** `unknown`: too little history, or not measured. `low`: less than it used, or it can be killed at its limit. `throttled`: its limit holds it back. */
export type RequestState = 'unknown' | 'unset' | 'low' | 'throttled' | 'high' | 'ok';

export interface ResourceAdvice {
  request: number | null;
  limit: number | null;
  state: RequestState;
  suggestedRequest: number | null;
}

export interface ResourceItem {
  namespace: string;
  kind: string;
  name: string;
  container: string;
  /** False: it runs, and there are no samples of it now. */
  measured: boolean;
  pods: number;
  /** More of its pods, on nodes that measure nothing now. */
  silentPods: number;
  /** Hours of history there are. */
  hours: number;
  /** Millicores. */
  cpu: ResourceAdvice;
  cpuP95: number;
  cpuPeak: number;
  throttledRatio: number;
  throttled: boolean;
  /** Bytes. */
  memory: ResourceAdvice;
  memoryPeak: number;
  /** Null where it has no limit. */
  suggestedMemoryLimit: number | null;
  oomKills: number;
}

export interface ResourceRecommendations {
  enabled: boolean;
  days: number;
  computedAt: string | null;
  stale: boolean;
  /** The last calculation failed. */
  failed: boolean;
  totals: {
    containers: number;
    unknown: number;
    cpuOverMillis: number;
    memoryOverBytes: number;
    cpuUnderMillis: number;
    memoryUnderBytes: number;
  };
  items: ResourceItem[];
  truncated: boolean;
}
