// Which labels stand for a pod: its workload's selector when the Broker has a
// usable one, else its own. The Broker makes the same choice for the policies it
// generates (broker/src/netpol, PodDetail::selector).

import type { PodInfo } from '../types';

/** Label keys known to name one pod, run or revision rather than a workload:
 *  the Broker's INSTANCE_LABELS (profile_export.rs), the Argo Rollouts hash
 *  and the Job labels. The list decides what a WARNING names and whether a
 *  stored selector is trusted. It never changes which labels a selector is
 *  built from. */
export const REVISION_LABEL_KEYS: ReadonlySet<string> = new Set([
  'pod-template-hash',
  'rollouts-pod-template-hash',
  'controller-revision-hash',
  'pod-template-generation',
  'statefulset.kubernetes.io/pod-name',
  'apps.kubernetes.io/pod-index',
  'controller-uid',
  'batch.kubernetes.io/controller-uid',
  'job-name',
  'batch.kubernetes.io/job-name',
  'batch.kubernetes.io/job-completion-index',
]);

/**
 * A stored workload selector that can be used as a selector for a pod with
 * these labels, or null: a non-empty JSON object whose values are all
 * strings, that names no per-revision key, and that the pod's own labels
 * contain, key for key and value for value. The column is free-form JSON on
 * the Broker: an array used to render as `"0": app`, and a number value threw
 * in the YAML writer. It is used whole or not at all, since dropping the
 * entries that do not parse would leave one that matches more pods. A
 * ReplicaSet's own selector carries `pod-template-hash`, and one that reached
 * the record would be no more stable than the pod's labels. A selector the
 * pod's labels do not contain does not select the pod, whatever the record
 * says: the labels changed after it was stored, or the record holds no labels
 * to check it against.
 */
export function usableWorkloadSelector(v: unknown, podLabels: Record<string, string> | null | undefined): Record<string, string> | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const entries = Object.entries(v);
  if (entries.length === 0) return null;
  if (entries.some(([k, val]) => typeof val !== 'string' || REVISION_LABEL_KEYS.has(k) || podLabels?.[k] !== val)) return null;
  return v as Record<string, string>;
}

export interface SelectorChoice {
  /** null when the record has neither a usable stored selector nor labels. */
  labels: Record<string, string> | null;
  /** `workload`: the stored selector. `pod`: the pod's own labels, untouched. */
  source: 'workload' | 'pod' | 'none';
}

/** The labels a selector for this pod is built from: see the file comment. */
export function podSelector(pod: Pick<PodInfo, 'workload_selector_labels' | 'pod_obj'>): SelectorChoice {
  const labels = pod.pod_obj?.metadata?.labels;
  const stored = usableWorkloadSelector(pod.workload_selector_labels, labels);
  if (stored) return { labels: stored, source: 'workload' };
  if (labels && Object.keys(labels).length > 0) return { labels, source: 'pod' };
  return { labels: null, source: 'none' };
}

/** A comment line that warns, as opposed to one that only explains. */
export const isWarningLine = (line: string): boolean => line.startsWith('WARNING:');

/**
 * The lines the editor raises as an alert: the policy's leading block when it
 * warns, and every WARNING above a rule (a peer selected by labels known to
 * change), each once, in document order. Empty when nothing warns.
 */
export function policyAlertLines(leading: readonly string[] | undefined, rules: readonly { comments?: string[] }[]): string[] {
  const head = leading?.some(isWarningLine) ? [...leading] : [];
  const above = rules.flatMap((r) => r.comments ?? []).filter(isWarningLine);
  return Array.from(new Set([...head, ...above]));
}
