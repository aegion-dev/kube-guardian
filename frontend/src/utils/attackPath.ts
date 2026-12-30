import type { AttackPath, GainKind } from '../types/attackPath';

export const SCOPE_LABEL = {
  public: 'From the internet',
  private: 'From a private address',
  unknown: 'From outside',
} as const;

export const GAIN_LABEL: Record<GainKind, string> = {
  permissions: 'Kubernetes permissions',
  node: 'access to its node',
  secrets: 'secrets',
};

/** How far away an attacker can start: at its own way in, or at that of the workload before it. */
export const startScope = (p: AttackPath) => (p.state === 'through' ? (p.through?.[0]?.scope ?? null) : p.scope);

export function exploitableText({ exploitable: n, scan }: AttackPath): string {
  if (scan === 'unread') return 'Not known: reading its vulnerabilities took too long';
  if (n === null) return 'Not known: its images were not scanned';
  if (n === 0 && scan === 'unrated') return 'Not known: only Grype says which vulnerabilities are exploited, and there is no current Grype report on its images';
  if (n === 0) return `No vulnerability that is known or likely to be exploited${scan === 'partial' ? ' in what was scanned, which is not everything' : ''}`;
  return `${n} ${n === 1 ? 'vulnerability' : 'vulnerabilities'} known or likely to be exploited`;
}
