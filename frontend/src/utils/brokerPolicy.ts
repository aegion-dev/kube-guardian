import { apiClient } from '../services/api';
import type { PodNodeData } from '../types';
import { CILIUM_NAMESPACE_LABEL, type CiliumEgressRule, type CiliumIngressRule, type CiliumNetworkPolicy, type EndpointSelector } from '../types/ciliumPolicy';
import type { IPBlock, NetworkPolicy, NetworkPolicyPeer, NetworkPolicyRule } from '../types/networkPolicy';

/**
 * The policies the editor starts from. The Broker generates them
 * (`GET /pod/policy/{name}`, broker/src/netpol), as it does for the assistant
 * and the kubectl plugin; here they become what the editor edits.
 */

export type BrokerPolicyKind = 'kubernetes' | 'cilium';

/** The Broker's answer. */
export interface PodPolicy {
  namespace: string;
  podName: string;
  /** How many connections it was made from. Without any it denies everything. */
  flows: number;
  /** There are more than were read; the newest are in it. */
  truncated: boolean;
  policy: unknown;
  /** Lines above the document, and above each rule by its place in the list. */
  comments: { header: string[]; ingress: Record<string, string[]>; egress: Record<string, string[]> };
  yaml: string;
}

/** What an editor starts from. */
export interface Generated<P> {
  policy: P;
  flows: number;
  truncated: boolean;
}

/** Pod names go in the address, which proxies cut off at 8 KiB. */
const PODS_LENGTH_MAX = 6000;

/** The names of a node's live pods, as many as fit. The policy says which it was made from. */
export function podNames(node: Pick<PodNodeData, 'pod' | 'pods'>): string[] {
  const names: string[] = [];
  let length = 0;
  for (const { pod_name } of node.pods?.length ? node.pods : [node.pod]) {
    length += pod_name.length + 3;
    if (length > PODS_LENGTH_MAX) break;
    names.push(pod_name);
  }
  return names;
}

const read = (node: PodNodeData, kind: BrokerPolicyKind): Promise<PodPolicy> =>
  apiClient.getPodPolicy(node.pod.pod_name, node.pod.pod_namespace ?? undefined, kind, podNames(node));

/** The name of the exported object: the same for every pod of a workload. */
const baseName = (node: PodNodeData): string => node.pod.pod_identity || node.pod.pod_name;

/** Only what is there: the editor tells an absent list from an empty one. */
const notes = (lines: string[] | undefined) => (lines?.length ? { comments: lines } : {});
const warnings = (made: PodPolicy) => (made.comments.header.length ? { warnings: made.comments.header } : {});

interface Selector { matchLabels?: Record<string, string> }
interface K8sPeer { podSelector?: Selector; namespaceSelector?: Selector; ipBlock?: IPBlock }
interface K8sRule { from?: K8sPeer[]; to?: K8sPeer[]; ports?: { protocol?: string; port: string | number }[] }
interface K8sPolicy {
  spec: { podSelector: Selector; policyTypes?: string[]; ingress?: K8sRule[]; egress?: K8sRule[] };
}

const labels = (s: Selector): EndpointSelector => ({ matchLabels: s.matchLabels ?? {} });

export function toNetworkPolicy(made: PodPolicy, name: string): NetworkPolicy {
  const { spec } = made.policy as K8sPolicy;
  const rules = (direction: 'ingress' | 'egress'): { [k in typeof direction]?: NetworkPolicyRule[] } => {
    const list = spec[direction];
    if (!list?.length) return {};
    return {
      [direction]: list.map((r, i): NetworkPolicyRule => ({
        id: `${direction}-${i}`,
        peers: (r.from ?? r.to ?? []).map((p): NetworkPolicyPeer => ({
          ...(p.podSelector && { podSelector: labels(p.podSelector) }),
          ...(p.namespaceSelector && { namespaceSelector: labels(p.namespaceSelector) }),
          ...(p.ipBlock && { ipBlock: p.ipBlock }),
        })),
        ports: (r.ports ?? []).map((p) => ({ protocol: p.protocol ?? 'TCP', port: p.port })),
        ...notes(made.comments[direction][i]),
      })),
    };
  };
  return {
    ...warnings(made),
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: { name, namespace: made.namespace },
    spec: { podSelector: labels(spec.podSelector), policyTypes: spec.policyTypes ?? [], ...rules('ingress'), ...rules('egress') },
  };
}

/** Cilium knows a pod's labels as `k8s:app`, and takes `app` for the same. The
 *  editor shows, and exports, them as the pod has them. */
const endpoint = (s: Selector): EndpointSelector => ({
  matchLabels: Object.fromEntries(
    Object.entries(s.matchLabels ?? {}).map(([k, v]) => [k === CILIUM_NAMESPACE_LABEL ? k : k.replace(/^k8s:/, ''), v]),
  ),
});

interface CnpRule extends Omit<CiliumIngressRule & CiliumEgressRule, 'id' | 'toFQDNs' | 'fromEndpoints' | 'toEndpoints'> {
  fromEndpoints?: Selector[];
  toEndpoints?: Selector[];
}
interface CnpPolicy {
  spec: {
    endpointSelector: Selector;
    enableDefaultDeny?: { ingress?: boolean; egress?: boolean };
    ingress?: CnpRule[];
    egress?: CnpRule[];
  };
}

export function toCiliumPolicy(made: PodPolicy, name: string): CiliumNetworkPolicy {
  const { spec } = made.policy as CnpPolicy;
  const rules = (direction: 'ingress' | 'egress') => {
    // A direction denied outright is one empty rule. The editor has a switch
    // for it, and writes that rule itself.
    const list = (spec[direction] ?? []).flatMap((r, i) =>
      Object.keys(r).length === 0
        ? []
        : [{
          ...r,
          id: `${direction}-${i}`,
          // The Broker writes one entry for each port; the editor has one list.
          ...(r.toPorts && { toPorts: [{ ports: r.toPorts.flatMap((t) => t.ports) }] }),
          ...(r.fromEndpoints && { fromEndpoints: r.fromEndpoints.map(endpoint) }),
          ...(r.toEndpoints && { toEndpoints: r.toEndpoints.map(endpoint) }),
          ...notes(made.comments[direction][i]),
        }],
    );
    return list.length ? { [direction]: list } : {};
  };
  return {
    ...warnings(made),
    apiVersion: 'cilium.io/v2',
    kind: 'CiliumNetworkPolicy',
    metadata: { name, namespace: made.namespace },
    spec: {
      endpointSelector: endpoint(spec.endpointSelector),
      // Left out, Cilium denies the rest in each direction that has a rule.
      defaultDeny: {
        ingress: spec.enableDefaultDeny?.ingress ?? !!spec.ingress?.length,
        egress: spec.enableDefaultDeny?.egress ?? !!spec.egress?.length,
      },
      ...rules('ingress'),
      ...rules('egress'),
    },
  };
}

export async function readNetworkPolicy(node: PodNodeData): Promise<Generated<NetworkPolicy>> {
  const made = await read(node, 'kubernetes');
  return { policy: toNetworkPolicy(made, `${baseName(node)}-policy`), flows: made.flows, truncated: made.truncated };
}

export async function readCiliumPolicy(node: PodNodeData): Promise<Generated<CiliumNetworkPolicy>> {
  const made = await read(node, 'cilium');
  return { policy: toCiliumPolicy(made, `${baseName(node)}-cilium-policy`), flows: made.flows, truncated: made.truncated };
}

/** Why there is no policy to edit, for the person who wanted one. */
export function policyReadFailure(error: unknown): string {
  const { status, data } = (error as { response?: { status?: number; data?: unknown } } | null)?.response ?? {};
  if (status === 404) {
    return 'The Broker has no record of this pod, or is older than 1.21.0 (chart 1.30.0) and cannot generate policies.';
  }
  if (status === 401 || status === 403) return 'You may not read what this policy is made from.';
  if (status === 503) return 'The Broker is busy.';
  if (status === 422 && typeof data === 'string' && data) return data;
  const said = typeof data === 'string' && data ? data.slice(0, 200) : error instanceof Error ? error.message : 'unknown error';
  return `The Broker did not answer with a policy: ${said}`;
}
