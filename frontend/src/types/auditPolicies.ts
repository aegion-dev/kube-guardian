/** `GET /audit/policies`: the audit policies, each as the NetworkPolicies that enforce it. */
export interface AuditPolicyDocument {
  namespace: string;
  /** The namespace has a NetworkPolicy of this name, which applying this one overwrites. Null: not known. */
  replaces: boolean | null;
  yaml: string;
}

export interface AuditPolicy {
  kind: 'AuditNetworkPolicy' | 'AuditClusterNetworkPolicy';
  namespace: string | null;
  name: string;
  problem: string | null;
  documents: AuditPolicyDocument[];
}

export interface AuditPolicies {
  available: boolean;
  reason: string | null;
  policies: AuditPolicy[];
}
