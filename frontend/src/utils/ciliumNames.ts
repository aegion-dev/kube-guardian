import type { WorkloadProfile } from '../types/profile';
import type { CiliumEgressRule, CiliumIngressRule, CiliumNetworkPolicy, EndpointSelector, PortProtocol } from '../types/ciliumPolicy';
import { peerCIDR } from './ipCidr';

/** Address (as the CIDR a rule has for it) -> the names a workload looked up that led to it.
 *  `all`: these are all that kguardian knows. */
export type NamesByCidr = Map<string, { names: string[]; all: boolean }>;

/** What the Broker knows of the addresses a workload connects to. */
export function namesByCidr(profile: WorkloadProfile): NamesByCidr {
  const out: NamesByCidr = new Map();
  for (const p of profile.dimensions.network.peers) {
    const cidr = p.names?.length && p.peer.ip ? peerCIDR(p.peer.ip) : null;
    if (cidr && p.names) out.set(cidr, { names: p.names, all: p.names.length >= (p.namesTotal ?? Infinity) });
  }
  return out;
}

/** Whether kguardian saw every lookup it could. False when some were lost, or
 *  not every node reports. */
export const sawAllNames = (profile: WorkloadProfile) => {
  const seen = profile.dimensions.network.dnsNames;
  return seen?.mode === 'on' && seen.namesComplete;
};

/**
 * Whether a rule renders: it names at least one endpoint selector, CIDR,
 * entity or DNS name. A rule with none selects every peer (with only `toPorts`, every
 * peer on those ports), so a rule the editor holds with no peers is left out
 * of the YAML rather than exported as allow-all; the editor says so on the
 * rule. An empty selector (`matchLabels: {}`) is an explicit peer and counts.
 */
export function ciliumRuleHasPeers(rule: CiliumIngressRule | CiliumEgressRule): boolean {
  const r = rule as CiliumIngressRule & CiliumEgressRule;
  return [r.fromEndpoints, r.fromCIDR, r.fromCIDRSet, r.fromEntities, r.toEndpoints, r.toCIDR, r.toCIDRSet, r.toEntities, r.toFQDNs].some((peers) => (peers?.length ?? 0) > 0);
}

/** The cluster's DNS server, which can listen on another port than its Service. */
const DNS_LABELS = [
  ['k8s-app', 'kube-dns'],
  ['app.kubernetes.io/name', 'coredns'],
  ['dns.operator.openshift.io/daemonset-dns', 'default'],
];
const DNS_NAMESPACES = ['kube-system', 'openshift-dns'];

const labelOf = (e: EndpointSelector, k: string) => e.matchLabels[k] ?? e.matchLabels[`k8s:${k}`];
const labelledDns = (e: EndpointSelector) => DNS_LABELS.some(([k, v]) => labelOf(e, k) === v);

/** Everything the rule allows is the cluster's own DNS server. A label alone does
 *  not show that: any pod can carry it. */
function clusterDns(r: CiliumEgressRule, namespace: string): boolean {
  if (r.toCIDR?.length || r.toEntities?.length || !r.toEndpoints?.length) return false;
  return r.toEndpoints.every((e) => labelledDns(e) && DNS_NAMESPACES.includes(labelOf(e, 'io.kubernetes.pod.namespace') ?? namespace));
}

/** The ports of a rule on which it allows DNS. */
function dnsPorts(r: CiliumEgressRule): PortProtocol[] {
  // Names are written as a rule of their own.
  if (!ciliumRuleHasPeers({ ...r, toFQDNs: undefined })) return [];
  const all = ports(r);
  const server = r.toEndpoints?.some(labelledDns);
  const udp = new Set(all.filter((p) => p.protocol === 'UDP').map((p) => p.port));
  const dns = (port: string) => port === '53' || (server && (udp.has(port) || /^dns(-|$)/.test(port)));
  return all.filter((p) => dns(p.port) && p.protocol !== 'SCTP');
}

/** The peers of a rule, to tell when they change. */
export const peersKey = (r: CiliumEgressRule) =>
  JSON.stringify([r.toCIDR ?? [], r.toEntities ?? [], (r.toEndpoints ?? []).map((e) => Object.entries(e.matchLabels).sort())]);

/** The user trusts the DNS server of this rule, and it is still for that one. */
export const trustsDns = (r: CiliumEgressRule) => r.trustedDns !== undefined && r.trustedDns === peersKey(r);

/**
 * The ports on which Cilium is to read DNS answers. Those decide where a name
 * leads, so of a server that is not the cluster's own only when the user says so:
 * a program that was broken into can have asked one of the attacker's.
 */
const lookupPorts = (r: CiliumEgressRule, namespace: string) =>
  clusterDns(r, namespace) || trustsDns(r) ? dnsPorts(r) : [];

/** Whether a rule of the policy lets Cilium learn where a name leads. */
export const allowsDns = (policy: CiliumNetworkPolicy) =>
  (policy.spec.egress ?? []).some((r) => lookupPorts(r, policy.metadata.namespace).length > 0);

/** Rules for DNS servers that are not the cluster's own. */
export const otherDns = (policy: CiliumNetworkPolicy) =>
  (policy.spec.egress ?? []).filter((r) => !clusterDns(r, policy.metadata.namespace) && dnsPorts(r).length > 0);

export const usesNames = (policy: CiliumNetworkPolicy) => (policy.spec.egress ?? []).some((r) => (r.toFQDNs?.length ?? 0) > 0);

/** The only thing it allows is one address, for which nothing is noted. */
function onlyAddress(r: CiliumEgressRule): string | null {
  const other = r.toEndpoints?.length || r.toEntities?.length || r.toFQDNs?.length || r.comments?.length;
  return !other && r.toCIDR?.length === 1 ? r.toCIDR[0] : null;
}

const ports = (r: CiliumEgressRule) => (r.toPorts ?? []).flatMap((p) => p.ports);
const portKey = (r: CiliumEgressRule) => ports(r).map((p) => `${p.port}/${p.protocol}`).sort().join();

const NAMES_WARNING = [
  'Cilium allows a name in toFQDNs from the moment it sees the pod look it up.',
  'Restart the pods after you apply this policy, or they cannot reach what they looked up before.',
];
const NO_DNS_WARNING = [
  'No rule here is for the DNS server. Unless another policy does, and has "rules: dns:" on it,',
  'Cilium cannot see where the names in toFQDNs lead, and the pods cannot reach them.',
];

/** Which addresses each of its names led to. */
export function nameComments(r: CiliumEgressRule): string[] {
  return (r.toFQDNs ?? []).flatMap((n) => {
    const seen = r.ledTo?.get(n) ?? [];
    const more = seen.length > 3 ? ` and ${seen.length - 3} more` : '';
    return seen.length ? [`${n} led to ${seen.slice(0, 3).join(', ')}${more}.`] : [];
  });
}

/**
 * The policy as Cilium takes it when it has names. Cilium reads DNS answers
 * only on ports with a rule for it, and those may have no other traffic. A rule
 * with names may have no other peers.
 */
export function ruledForNames(policy: CiliumNetworkPolicy): CiliumNetworkPolicy {
  if (!usesNames(policy)) return policy;
  const apart = (policy.spec.egress ?? []).flatMap((r): CiliumEgressRule[] => {
    if (!r.toFQDNs?.length) return [r];
    const names = { id: r.id, toFQDNs: r.toFQDNs, toPorts: r.toPorts, comments: nameComments(r) };
    const others = { ...r, id: `${r.id}-peers`, toFQDNs: undefined };
    return ciliumRuleHasPeers(others) ? [others, names] : [{ ...names, comments: [...(r.comments ?? []), ...names.comments] }];
  });
  const egress = apart.flatMap((r): CiliumEgressRule[] => {
    const dns = lookupPorts(r, policy.metadata.namespace);
    if (dns.length === 0) return [r];
    const rest = ports(r).filter((p) => !dns.includes(p));
    const comments = trustsDns(r) ? [...(r.comments ?? []), 'The answers of this DNS server decide where the names in toFQDNs lead.'] : r.comments;
    const lookups = { ...r, comments, toPorts: [{ ports: dns }], dnsLookups: true };
    return rest.length > 0 ? [lookups, { ...r, id: `${r.id}-other`, toPorts: [{ ports: rest }] }] : [lookups];
  });
  const warnings = [...(policy.warnings ?? []), ...NAMES_WARNING, ...(allowsDns(policy) ? [] : NO_DNS_WARNING)];
  return { ...policy, warnings, spec: { ...policy.spec, egress } };
}

/** A name that could take the place of addresses in the policy. */
export interface NameOffer {
  name: string;
  addresses: string[];
  /** No other name that kguardian saw led to any of these. */
  sole: boolean;
}

/** The names of a rule that is for one address only, when all are known. */
function namesOf(r: CiliumEgressRule, known: NamesByCidr): { address: string; names: string[] } | null {
  const cidr = onlyAddress(r);
  const found = cidr === null ? undefined : known.get(cidr);
  return cidr !== null && found?.all && dnsPorts(r).length === 0 ? { address: cidr.replace(/\/\d+$/, ''), names: found.names } : null;
}

/**
 * What can be offered, or `no_dns` when the policy has no rule for a trusted DNS
 * server, without which Cilium cannot learn where a name leads. An address with more
 * names than are known stays an address.
 */
export function namesFor(policy: CiliumNetworkPolicy, known: NamesByCidr): NameOffer[] | 'no_dns' {
  const by = new Map<string, NameOffer>();
  for (const r of policy.spec.egress ?? []) {
    const found = namesOf(r, known);
    for (const name of found?.names ?? []) {
      const offer = by.get(name) ?? { name, addresses: [], sole: true };
      if (found && !offer.addresses.includes(found.address)) offer.addresses.push(found.address);
      offer.sole &&= found?.names.length === 1;
      by.set(name, offer);
    }
  }
  return by.size > 0 && !allowsDns(policy) ? 'no_dns' : [...by.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/** The policy with the chosen names in place of the addresses they led to. */
export function withNames(policy: CiliumNetworkPolicy, known: NamesByCidr, chosen: ReadonlySet<string>): CiliumNetworkPolicy {
  const out: CiliumEgressRule[] = [];
  // Rules for the same ports become one: many addresses often share a name.
  const byPorts = new Map<string, Map<string, string[]>>();
  for (const r of policy.spec.egress ?? []) {
    const found = namesOf(r, known);
    const names = found?.names.filter((n) => chosen.has(n)) ?? [];
    if (!found || names.length === 0) {
      out.push(r);
      continue;
    }
    const key = portKey(r);
    let ledTo = byPorts.get(key);
    if (!ledTo) {
      ledTo = new Map();
      byPorts.set(key, ledTo);
      out.push({ id: r.id, toPorts: r.toPorts, ledTo });
    }
    for (const n of names) ledTo.set(n, [...(ledTo.get(n) ?? []), found.address]);
  }
  const egress = out.map((r) => (r.ledTo && !r.toFQDNs ? { ...r, toFQDNs: [...r.ledTo.keys()].sort() } : r));
  return { ...policy, spec: { ...policy.spec, egress } };
}

/** A name for `matchName`: one a host can have, without `*`. */
export function isValidFqdn(name: string): boolean {
  return name.length <= 253 && /^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*\.?$/i.test(name);
}
