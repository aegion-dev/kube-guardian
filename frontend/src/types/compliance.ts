import type { Treatment } from './exceptions';

/** Broker compliance report (`/compliance`, `/compliance/results`). */
export type ControlStatus = 'passing' | 'failing' | 'accepted' | 'unknown';
export type CheckStatus = 'pass' | 'fail' | 'accepted' | 'unknown';

export interface ComplianceControl {
  id: string;
  /** kguardian's wording, not the framework's. */
  title: string;
  /** What the checks do not show. */
  note: string | null;
  checks: string[];
  status: ControlStatus;
  /** What the numbers count. Absent from an older Broker: workloads. */
  counts?: 'workloads' | 'nodes';
  pass: number;
  fail: number;
  /** Every failure is covered by an exception. Never a pass. */
  accepted: number;
  unknown: number;
}

/** An accepted failure: from the chart's `broker.compliance.exceptions`, or approved in the UI. */
export interface ComplianceException {
  namespace: string | null;
  /** Set instead of `namespace` for checks on nodes: a name, or `*` for every node. Absent from an older Broker. */
  node?: string | null;
  kind: string | null;
  name: string | null;
  checks: string[];
  reason: string | null;
  owner: string | null;
  /** The last day it applies. */
  expires: string | null;
  status: 'active' | 'expired' | 'invalid';
  /** Failures it accepts now. */
  accepted: number;
  problem: string | null;
  /** Those approved in the UI have a number. An older Broker leaves these out. */
  id?: number | null;
  approvedBy?: string | null;
  treatment?: Treatment | null;
  mitigations?: string | null;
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
  checks: Array<{ id: string; title: string; pass: number; fail: number; accepted: number; unknown: number }>;
  exceptions: ComplianceException[];
  /** The exceptions file could not be used; nothing is accepted. */
  exceptionsError: string | null;
  frameworks: ComplianceFramework[];
}

export interface ComplianceResult {
  namespace: string;
  kind: string;
  name: string;
  computedAt: string | null;
  results: Array<{ check: string; status: CheckStatus; evidence: string | null; exception: { reason: string; owner: string; expires: string; treatment?: Treatment; mitigations?: string | null; id?: number | null; approvedBy?: string | null } | null }>;
}

export interface ComplianceResultsPage {
  items: ComplianceResult[];
  nextAfter: string | null;
}

export interface ComplianceCount {
  status: ControlStatus;
  pass: number;
  fail: number;
  accepted: number;
  unknown: number;
}

/** Broker `/compliance/history`. A day nothing was recorded on is absent. */
export interface ComplianceHistory {
  framework: string;
  /** 0 = history is off. */
  keptDays: number;
  requestedDays: number;
  /** The Broker's UTC day. */
  today: string;
  days: Array<{
    day: string;
    brokerVersion: string;
    workloads: { total: number; evaluated: number; truncated: boolean };
    summary: Record<ControlStatus, number>;
  }>;
  /** Controls that differ between the first and the last day. */
  changes: Array<{ id: string; title: string; from: ComplianceCount | null; to: ComplianceCount | null }>;
}
