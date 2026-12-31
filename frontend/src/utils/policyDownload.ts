import type { PodNodeData } from '../types';
import type { NetworkExportFormat } from '../hooks/policyEditor/usePolicyExport';
import { policyReadFailure, readCiliumPolicy, readNetworkPolicy } from './brokerPolicy';
import { toAuditNetworkPolicy } from './auditNetworkPolicy';
import { policyToYAML } from './networkPolicyYaml';
import { ciliumPolicyToYAML } from './ciliumPolicyYaml';

export interface PolicyFile {
  text: string;
  count: number;
  /** The workloads without a policy, and why. */
  left: { name: string; why: string }[];
}

const AT_ONCE = 4;

/**
 * The policy of each workload, as the editor shows it before anything is
 * edited, in one file. A workload nothing was seen of is left out: its policy
 * would deny everything.
 */
export async function policiesOf(
  workloads: readonly PodNodeData[],
  format: NetworkExportFormat,
  progress: (done: number) => void = () => {},
): Promise<PolicyFile> {
  const made: (string | null)[] = workloads.map(() => null);
  const left: PolicyFile['left'] = [];
  let next = 0;
  let done = 0;
  const one = async (i: number) => {
    const w = workloads[i];
    const name = `${w.pod.pod_namespace ?? 'default'}/${w.pod.pod_identity || w.pod.pod_name}`;
    try {
      let flows: number;
      let text: string;
      let truncated: boolean;
      if (format === 'cilium') {
        const g = await readCiliumPolicy(w);
        [flows, text, truncated] = [g.flows, ciliumPolicyToYAML(g.policy), g.truncated];
      } else {
        const g = await readNetworkPolicy(w);
        [flows, text, truncated] = [g.flows, policyToYAML(format === 'audit' ? toAuditNetworkPolicy(g.policy) : g.policy), g.truncated];
      }
      if (truncated) text = `# Made from the newest part of this workload's traffic only: rules may be missing.\n${text}`;
      if (flows === 0) left.push({ name, why: 'no traffic was seen, so its policy would deny everything' });
      else made[i] = text;
    } catch (e) {
      left.push({ name, why: policyReadFailure(e) });
    }
    progress(++done);
  };
  await Promise.all(
    Array.from({ length: AT_ONCE }, async () => {
      while (next < workloads.length) await one(next++);
    }),
  );
  const docs = made.filter((t): t is string => t !== null).map((t) => (t.endsWith('\n') ? t : `${t}\n`));
  left.sort((a, b) => a.name.localeCompare(b.name));
  const missing = left.map((l) => `# left out: ${l.name}: ${l.why.replace(/\s+/g, ' ')}\n`).join('');
  return { text: missing + docs.join('---\n'), count: docs.length, left };
}
