import type { PodPolicy } from '../utils/brokerPolicy';

/** One rule of a made-up answer: the peer by address, labels or entities. */
interface Rule {
  cidr?: string;
  labels?: Record<string, string>;
  /** The peer's namespace, when it is another one. */
  namespace?: string;
  entities?: string[];
  /** As `8080/TCP`. */
  ports: string[];
  note?: string;
}

interface Made {
  ingress?: Rule[];
  egress?: Rule[];
  /** The directions it covers; without it the ones that have rules, or both. */
  covers?: ('ingress' | 'egress')[];
  labels?: Record<string, string>;
  header?: string[];
  flows?: number;
  truncated?: boolean;
}

const NAMESPACE = 'k8s:io.kubernetes.pod.namespace';
const prefixed = (labels: Record<string, string>) => Object.fromEntries(Object.entries(labels).map(([k, v]) => [`k8s:${k}`, v]));

/** What the Broker answers to `getPodPolicy`, in the shape of its goldens. */
export function podPolicy(made: Made, podName: string, namespace: string, type: 'kubernetes' | 'cilium'): PodPolicy {
  const { ingress = [], egress = [], labels = { app: 'web' }, header = [], truncated = false } = made;
  const covers = made.covers ?? (['ingress', 'egress'] as const).filter((d) => made[d]?.length || (!ingress.length && !egress.length));
  const lists = { ingress, egress };
  const [from, to] = ['ingress', 'egress'].map((d) => (d === 'ingress' ? 'from' : 'to'));
  const k8sRule = (word: string) => (r: Rule) => ({
    [word]: [r.cidr
      ? { ipBlock: { cidr: r.cidr } }
      : {
        podSelector: { matchLabels: r.labels },
        ...(r.namespace && { namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': r.namespace } } }),
      }],
    ports: r.ports.map((p) => ({ port: Number(p.split('/')[0]), protocol: p.split('/')[1] })),
  });
  const cnpRule = (word: string) => (r: Rule) => ({
    ...(r.entities
      ? { [`${word}Entities`]: r.entities }
      : r.cidr
        ? { [`${word}CIDR`]: [r.cidr] }
        : { [`${word}Endpoints`]: [{ matchLabels: { ...prefixed(r.labels ?? {}), ...(r.namespace && { [NAMESPACE]: r.namespace }) } }] }),
    toPorts: r.ports.map((p) => ({ ports: [{ port: p.split('/')[0], protocol: p.split('/')[1] }] })),
  });
  const spec = type === 'cilium'
    ? {
      endpointSelector: { matchLabels: prefixed(labels) },
      ...(!ingress.length && !egress.length && { enableDefaultDeny: { ingress: covers.includes('ingress'), egress: covers.includes('egress') } }),
      ...(covers.includes('ingress') && { ingress: ingress.length ? ingress.map(cnpRule(from)) : [{}] }),
      ...(covers.includes('egress') && { egress: egress.length ? egress.map(cnpRule(to)) : [{}] }),
    }
    : {
      podSelector: { matchLabels: labels },
      policyTypes: [...(covers.includes('ingress') ? ['Ingress'] : []), ...(covers.includes('egress') ? ['Egress'] : [])],
      ...(ingress.length && { ingress: ingress.map(k8sRule(from)) }),
      ...(egress.length && { egress: egress.map(k8sRule(to)) }),
    };
  const notes = (d: 'ingress' | 'egress') =>
    Object.fromEntries(lists[d].flatMap((r, i) => (r.note ? [[String(i), [r.note]]] : [])));
  return {
    namespace,
    podName,
    flows: made.flows ?? ingress.length + egress.length,
    truncated,
    policy: { spec },
    comments: { header, ingress: notes('ingress'), egress: notes('egress') },
    yaml: '',
  };
}

/** A `getPodPolicy` that gives this answer for every pod. */
export const answers = (made: Made) =>
  async (podName: string, namespace: string | undefined, type: 'kubernetes' | 'cilium') => podPolicy(made, podName, namespace ?? 'default', type);
