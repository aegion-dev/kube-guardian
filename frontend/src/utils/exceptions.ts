import type { ComplianceException } from '../types/compliance';
import type { RiskAcceptance, Treatment } from '../types/exceptions';

export const TREATMENTS: Array<{ id: Treatment; label: string; about: string }> = [
  { id: 'accepted', label: 'We accept the risk', about: 'It is known, and nothing more is done about it for now.' },
  { id: 'mitigated', label: 'It is dealt with another way', about: 'Something else keeps the risk small. Say what.' },
  { id: 'notApplicable', label: 'It does not apply here', about: 'The check is not about what this workload is for.' },
];

const SHORT: Record<Treatment, string> = { accepted: 'Risk accepted', mitigated: 'Dealt with another way', notApplicable: 'Does not apply' };
export const treatmentLabel = (t: Treatment | null | undefined): string => SHORT[t ?? 'accepted'] ?? SHORT.accepted;

/** What it is about, in words. */
export function scopeOf(e: Pick<RiskAcceptance | ComplianceException, 'namespace' | 'node' | 'kind' | 'name'>): string {
  if (e.node) return e.node === '*' ? 'Every node' : `Node ${e.node}`;
  return e.name ? `${e.namespace}/${e.name}` : `Everything in ${e.namespace}`;
}

/** Whether two names are one person, as the Broker compares them. */
export const samePerson = (a: string | undefined, b: string): boolean => a !== undefined && a.trim().toLowerCase() === b.trim().toLowerCase();
