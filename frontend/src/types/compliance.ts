/** Broker compliance report (`/compliance`, `/compliance/results`). */
export type ControlStatus = 'passing' | 'failing' | 'unknown';
export type CheckStatus = 'pass' | 'fail' | 'unknown';

export interface ComplianceControl {
  id: string;
  /** kguardian's wording, not the framework's. */
  title: string;
  /** What the checks do not show. */
  note: string | null;
  checks: string[];
  status: ControlStatus;
  /** Workloads. */
  pass: number;
  fail: number;
  unknown: number;
}

export interface ComplianceFramework {
  id: string;
  name: string;
  reference: string;
  summary: Record<ControlStatus | 'notAssessed', number>;
  controls: ComplianceControl[];
  notAssessed: Array<{ id: string; title: string; reason: string }>;
}

export interface ComplianceReport {
  generatedAt: string;
  namespace: string | null;
  disclaimer: string;
  workloads: { total: number; evaluated: number; truncated: boolean };
  oldestEvidenceAt: string | null;
  checks: Array<{ id: string; title: string; pass: number; fail: number; unknown: number }>;
  frameworks: ComplianceFramework[];
}

export interface ComplianceResult {
  namespace: string;
  kind: string;
  name: string;
  computedAt: string | null;
  results: Array<{ check: string; status: CheckStatus; evidence: string | null }>;
}

export interface ComplianceResultsPage {
  items: ComplianceResult[];
  nextAfter: string | null;
}
