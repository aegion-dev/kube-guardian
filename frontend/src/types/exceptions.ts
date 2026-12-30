import type { FollowUpEntry } from './followUps';

/** Why a failure is accepted. The report says `accepted` for each of them. */
export type Treatment = 'accepted' | 'mitigated' | 'notApplicable';

/** What someone asks for (broker/src/risk_acceptance.rs). */
export interface ExceptionWanted {
  namespace?: string;
  /** For checks on nodes: a name, or `*` for every node. */
  node?: string;
  kind?: string;
  name?: string;
  checks: string[];
  treatment: Treatment;
  reason: string;
  mitigations: string;
  evidenceUrl: string;
  owner: string;
  /** The last day it applies. */
  expires: string;
}

export interface RiskAcceptance extends Omit<ExceptionWanted, 'namespace' | 'node' | 'kind' | 'name'> {
  id: number;
  namespace: string | null;
  node: string | null;
  kind: string | null;
  name: string | null;
  state: 'requested' | 'approved' | 'declined' | 'withdrawn' | 'revoked' | 'expired';
  requestedBy: string;
  requestedAt: string;
  /** Empty until someone approves it. */
  approvedBy: string;
  approvedAt: string | null;
  endedAt: string | null;
}

export interface ExceptionRules {
  maxDays: number;
  selfApproval: boolean;
}

export interface ExceptionDetail {
  item: RiskAcceptance;
  entries: FollowUpEntry[];
  /** The failures it covers now, or would once approved, and on how many workloads or nodes. */
  covers: { failures: number; on: number; truncated: boolean };
}

export type Decision = 'approve' | 'decline' | 'revoke';
