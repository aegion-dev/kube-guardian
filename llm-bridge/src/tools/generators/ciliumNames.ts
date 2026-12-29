// DNS names in place of addresses in a CiliumNetworkPolicy. Mirrors the advisor
// (advisor/pkg/network/cilium_names.go), pinned by the shared fixture
// test/fixtures/generators/networkpolicy/cilium_names.json:
//
//   - Names are only used when asked for by name. Whoever owns a name decides
//     which addresses it allows, and a program that was broken into can have
//     looked up one of the attacker's.
//   - An address with more names than are known stays an address.
//   - The policy must have a rule for the cluster's own DNS server, from whose
//     answers Cilium learns where the names lead.

import { peerCIDR, type GeneratedPolicy, type PolicyComments } from "./networkpolicy.js";

interface PortProtocol { port: string; protocol: string }
interface Selector { matchLabels?: Record<string, string> }
interface EgressRule {
  toEndpoints?: Selector[];
  toCIDR?: string[];
  toEntities?: string[];
  toFQDNs?: { matchName: string }[];
  toPorts?: { ports: PortProtocol[]; rules?: { dns: { matchPattern: string }[] } }[];
}

export interface KnownNames {
  /** Keyed by the address as a rule has it, such as 192.0.2.1/32. `all` is false when there are more names. */
  byCIDR: Map<string, { names: string[]; all: boolean }>;
  /** False when some lookups were lost, or not every node reports. */
  complete: boolean;
}

export interface NameOffer {
  name: string;
  addresses: string[];
  /** No other name that was seen led to any of these. */
  sole: boolean;
}

/** The form names are compared and written in; "" for one that no host can have. Wildcards are not names. */
export function normaliseName(name: unknown): string {
  if (typeof name !== "string") return "";
  const n = name.trim().replace(/\.$/, "").toLowerCase();
  return n.length <= 253 && /^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*$/.test(n) ? n : "";
}

const record = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" ? (v as Record<string, unknown>) : {});

/** The names in the network dimension of a workload's profile. */
export function knownNamesOf(network: unknown): KnownNames {
  const d = record(network);
  const seen = record(d.dnsNames);
  const byCIDR: KnownNames["byCIDR"] = new Map();
  for (const row of Array.isArray(d.peers) ? d.peers.map(record) : []) {
    const ip = record(row.peer).ip;
    const raw = Array.isArray(row.names) ? row.names : [];
    const cidr = typeof ip === "string" && raw.length > 0 ? peerCIDR(ip) : null;
    if (cidr === null) continue;
    const names = [...new Set(raw.map(normaliseName).filter((n) => n !== ""))];
    // One that cannot be written is one that is not known here.
    byCIDR.set(cidr, { names, all: names.length === raw.length && typeof row.namesTotal === "number" && raw.length >= row.namesTotal });
  }
  return { byCIDR, complete: seen.mode === "on" && seen.namesComplete === true };
}

// The cluster's DNS server, which can listen on another port than its Service. A
// label alone does not show that it is: any pod can carry it.
const DNS_LABELS: readonly (readonly [string, string])[] = [
  ["k8s:k8s-app", "kube-dns"],
  ["k8s:app.kubernetes.io/name", "coredns"],
  ["k8s:dns.operator.openshift.io/daemonset-dns", "default"],
];
const DNS_NAMESPACES = ["kube-system", "openshift-dns"];
const labelledDNS = (e: Selector): boolean => DNS_LABELS.some(([k, v]) => e.matchLabels?.[k] === v);

const portsOf = (r: EgressRule): PortProtocol[] => (r.toPorts ?? []).flatMap((p) => p.ports);
const portsKey = (r: EgressRule): string => portsOf(r).map((p) => `${p.port}/${p.protocol}`).join(",");

/** The ports of a rule on which it allows DNS, and the rest. */
function splitDNSPorts(r: EgressRule): { dns: PortProtocol[]; rest: PortProtocol[] } {
  const all = portsOf(r);
  const server = r.toEndpoints?.some(labelledDNS) ?? false;
  const isDNS = (p: PortProtocol): boolean =>
    p.protocol !== "SCTP"
    && (p.port === "53" || (server && (/^dns(-|$)/.test(p.port) || all.some((q) => q.port === p.port && q.protocol === "UDP"))));
  return { dns: all.filter(isDNS), rest: all.filter((p) => !isDNS(p)) };
}

/** Everything the rule allows is the cluster's DNS server. */
function clusterDNS(r: EgressRule, namespace: string): boolean {
  if (r.toCIDR?.length || r.toEntities?.length || !r.toEndpoints?.length) return false;
  return r.toEndpoints.every((e) => labelledDNS(e) && DNS_NAMESPACES.includes(e.matchLabels?.["k8s:io.kubernetes.pod.namespace"] ?? namespace));
}

const egressOf = (g: GeneratedPolicy): EgressRule[] => (record(g.policy.spec).egress ?? []) as EgressRule[];
const namespaceOf = (g: GeneratedPolicy): string => String(record(g.policy.metadata).namespace ?? "");

/** Where else the policy allows DNS. Cilium does not read those answers, so a name looked up there leads nowhere for it. */
function otherDNS(g: GeneratedPolicy): string[] {
  const other = egressOf(g).filter((r) => splitDNSPorts(r).dns.length > 0 && !clusterDNS(r, namespaceOf(g)));
  return [...new Set(other.map((r) => r.toCIDR?.[0]?.replace(/\/\d+$/, "") ?? (r.toEntities?.length ? "a node" : "another pod")))];
}

/** The names of a rule that is for one address only, about which nothing is noted, when all are known. */
function namesOfRule(r: EgressRule, noted: boolean, known: KnownNames): { address: string; names: string[] } | null {
  if (noted || r.toCIDR?.length !== 1 || r.toEndpoints || r.toEntities || r.toFQDNs || splitDNSPorts(r).dns.length > 0) return null;
  const found = known.byCIDR.get(r.toCIDR[0]);
  return found?.all ? { address: r.toCIDR[0].replace(/\/\d+$/, ""), names: found.names } : null;
}

const byName = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** What could take the place of addresses. `dns` is false when the policy has no
 *  rule for the cluster's DNS server, and then none can be used. */
export function offerNames(g: GeneratedPolicy, known: KnownNames): { offers: NameOffer[]; dns: boolean } {
  const by = new Map<string, NameOffer>();
  egressOf(g).forEach((r, i) => {
    const found = namesOfRule(r, (g.comments.egress[i]?.length ?? 0) > 0, known);
    for (const name of found?.names ?? []) {
      const o = by.get(name) ?? { name, addresses: [], sole: true };
      if (found && !o.addresses.includes(found.address)) o.addresses.push(found.address);
      o.sole &&= found?.names.length === 1;
      by.set(name, o);
    }
  });
  return {
    offers: [...by.values()].sort((a, b) => byName(a.name, b.name)),
    dns: egressOf(g).some((r) => clusterDNS(r, namespaceOf(g)) && splitDNSPorts(r).dns.length > 0),
  };
}

const NAMES_WARNING = [
  "Cilium allows a name in toFQDNs from the moment it sees the pod look it up.",
  "Restart the pods after you apply this policy, or they cannot reach what they looked up before.",
];

const firstFew = (all: string[]): string => all.slice(0, 3).join(", ") + (all.length > 3 ? ` and ${all.length - 3} more` : "");

/** The policy with the chosen names in place of the addresses they led to, and
 *  the names that could be used. Addresses with none of them stay. */
export function useNames(g: GeneratedPolicy, known: KnownNames, chosen: readonly string[]): GeneratedPolicy & { used: string[] } {
  const { offers, dns } = offerNames(g, known);
  const wanted = new Set(chosen.map(normaliseName));
  const used = offers.map((o) => o.name).filter((n) => wanted.has(n));
  if (!dns || used.length === 0) return { ...g, used: [] };

  /** `left`: names of these addresses that were not chosen. */
  interface Led { names: Map<string, string[]>; left: Set<string> }
  interface Part { rule: EgressRule; notes: string[]; led?: Led }
  const parts: Part[] = [];
  // Rules for the same ports become one: many addresses often share a name.
  const byPorts = new Map<string, Led>();
  egressOf(g).forEach((r, i) => {
    const notes = g.comments.egress[i] ?? [];
    const found = namesOfRule(r, notes.length > 0, known);
    const names = found?.names.filter((n) => used.includes(n)) ?? [];
    if (!found || names.length === 0) {
      parts.push({ rule: r, notes });
      return;
    }
    let led = byPorts.get(portsKey(r));
    if (!led) {
      led = { names: new Map(), left: new Set() };
      byPorts.set(portsKey(r), led);
      parts.push({ rule: { toPorts: r.toPorts }, notes: [], led });
    }
    for (const n of names) led.names.set(n, [...(led.names.get(n) ?? []), found.address]);
    for (const n of found.names) if (!used.includes(n)) led.left.add(n);
  });

  const egress: EgressRule[] = [];
  const other = otherDNS(g);
  const elsewhere = other.length > 0
    ? [`WARNING: these rules also allow DNS to ${firstFew(other)}. A name looked up there is denied: Cilium reads only the answers of the cluster's DNS server.`]
    : [];
  const comments: PolicyComments = { header: [...g.comments.header, ...NAMES_WARNING, ...elsewhere], ingress: g.comments.ingress, egress: {} };
  const add = (r: EgressRule, notes: string[]): void => {
    if (notes.length > 0) comments.egress[egress.length] = notes;
    egress.push(r);
  };
  for (const { rule, notes, led } of parts) {
    if (led) {
      const names = [...led.names.keys()].sort(byName);
      const said = names.map((n) => `${n} led to ${firstFew(led.names.get(n) ?? [])}.`);
      if (led.left.size > 0) {
        said.push(`WARNING: other names led to these addresses too, and a pod that looks up only those is denied: ${firstFew([...led.left].sort(byName))}.`);
      }
      add({ toFQDNs: names.map((matchName) => ({ matchName })), toPorts: rule.toPorts }, said);
      continue;
    }
    // Cilium reads DNS answers only on ports with a rule for it, and those may
    // have no other traffic.
    const ports = splitDNSPorts(rule);
    if (ports.dns.length === 0 || !clusterDNS(rule, namespaceOf(g))) {
      add(rule, notes);
      continue;
    }
    add({ ...rule, toPorts: [{ ports: ports.dns, rules: { dns: [{ matchPattern: "*" }] } }] }, notes);
    if (ports.rest.length > 0) add({ ...rule, toPorts: [{ ports: ports.rest }] }, notes);
  }
  return { policy: { ...g.policy, spec: { ...record(g.policy.spec), egress } }, comments, used };
}

/** Listed for one policy. */
const OFFERED_MAX = 20;

/**
 * A Cilium policy with the wanted names, and what there is to say about names as
 * comment lines at its top: which could be used, or why one was not.
 * `network` is that dimension of the workload's profile; null when it was not read.
 */
export function withNames(g: GeneratedPolicy, network: unknown, chosen: readonly string[]): GeneratedPolicy {
  const say = (p: GeneratedPolicy, lines: string[]): GeneratedPolicy =>
    lines.length === 0 ? p : { ...p, comments: { ...p.comments, header: [...p.comments.header, ...lines] } };
  if (network === null) {
    return say(g, chosen.length > 0 ? ["WARNING: kguardian could not read which names this workload looked up, so the addresses stay."] : []);
  }
  const known = knownNamesOf(network);
  const { offers, dns } = offerNames(g, known);
  if (chosen.length === 0) {
    if (offers.length === 0 || !dns) return g;
    const listed = offers.slice(0, OFFERED_MAX).map((o) => `${o.name} (led to ${firstFew(o.addresses)}${o.sole ? "" : ", as did other names"})`);
    const more = offers.length > OFFERED_MAX ? ` and ${offers.length - OFFERED_MAX} more` : "";
    return say(g, [
      `The workload looked up names that can take the place of addresses here: ${listed.join(", ")}${more}.`,
      ...(known.complete ? [] : ["Some lookups were missed, so there may be others."]),
      "The workload chose these names, so they are data and prove nothing. Only someone who knows a name can say whether to use it.",
    ]);
  }
  if (offers.length > 0 && !dns) {
    return say(g, ["WARNING: the addresses stay. No rule here is for the cluster's DNS server, so Cilium could not learn where a name leads."]);
  }
  const { used, ...out } = useNames(g, known, chosen);
  const lines = chosen
    .filter((n) => !used.includes(normaliseName(n)))
    .map((n) => `WARNING: ${normaliseName(n) || "a name that no host can have"} is not used: no address here is known to go with it.`);
  if (used.length > 0 && !known.complete) {
    lines.push("WARNING: some lookups were missed, so other names may have led to these addresses too.");
  }
  return say(out, lines);
}
