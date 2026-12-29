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

export function exploitableText({ exploitable: n }: AttackPath): string {
  if (n === null) return 'Not scanned for vulnerabilities';
  if (n === 0) return 'No vulnerability that is known or likely to be exploited';
  return `${n} ${n === 1 ? 'vulnerability' : 'vulnerabilities'} known or likely to be exploited`;
}
