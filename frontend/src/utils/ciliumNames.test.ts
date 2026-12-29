import { expect, test } from 'vitest';
import { allowsDns, isValidFqdn, namesByCidr, namesFor, otherDns, peersKey, ruledForNames, sawAllNames, withNames, type NamesByCidr } from './ciliumNames';
import { ciliumPolicyToYAML, invalidCiliumCidrs } from './ciliumPolicyGenerator';
import type { CiliumEgressRule, CiliumNetworkPolicy } from '../types/ciliumPolicy';
import type { WorkloadProfile } from '../types/profile';

const rule = (id: string, r: Partial<CiliumEgressRule>, ...ports: string[]): CiliumEgressRule => ({
  id,
  ...r,
  toPorts: [{ ports: ports.map((p) => ({ port: p.split('/')[0], protocol: p.split('/')[1] })) }],
});
const SYSTEM = { 'k8s:io.kubernetes.pod.namespace': 'kube-system' };
const dns = rule('dns', { toEndpoints: [{ matchLabels: { 'k8s-app': 'kube-dns', ...SYSTEM } }] }, '53/UDP', '9153/TCP');
const policy = (...egress: CiliumEgressRule[]): CiliumNetworkPolicy => ({
  apiVersion: 'cilium.io/v2',
  kind: 'CiliumNetworkPolicy',
  metadata: { name: 'web', namespace: 'shop' },
  spec: { endpointSelector: { matchLabels: { app: 'web' } }, defaultDeny: { ingress: false, egress: true }, egress },
});
const known = (o: Record<string, string[]>, all = true): NamesByCidr => new Map(Object.entries(o).map(([c, names]) => [c, { names, all }]));
/** With every name that is offered. */
const all = (p: CiliumNetworkPolicy, k: NamesByCidr) => {
  const offers = namesFor(p, k);
  if (typeof offers === 'string') throw new Error(offers);
  return withNames(p, k, new Set(offers.map((o) => o.name)));
};

test('addresses of one name become one rule, and Cilium is told to read DNS', () => {
  const p = policy(
    dns,
    rule('a', { toCIDR: ['203.0.113.7/32'] }, '443/TCP'),
    rule('b', { toCIDR: ['203.0.113.8/32'] }, '443/TCP'),
    rule('c', { toCIDR: ['203.0.113.9/32'] }, '5432/TCP'),
    rule('d', { toCIDR: ['198.51.100.1/32'] }, '443/TCP'),
  );
  const k = known({ '203.0.113.7/32': ['cdn.example.com'], '203.0.113.8/32': ['api.example.com', 'cdn.example.com'], '203.0.113.9/32': ['db.example.com'] });
  expect(namesFor(p, k)).toEqual([
    { name: 'api.example.com', addresses: ['203.0.113.8'], sole: false },
    { name: 'cdn.example.com', addresses: ['203.0.113.7', '203.0.113.8'], sole: false },
    { name: 'db.example.com', addresses: ['203.0.113.9'], sole: true },
  ]);
  const r = all(p, k);
  const yaml = ciliumPolicyToYAML(r);
  expect(yaml).toContain(`  -
    toEndpoints:
    - matchLabels:
        "k8s-app": "kube-dns"
        "k8s:io.kubernetes.pod.namespace": "kube-system"
    toPorts:
    - ports:
      - port: "53"
        protocol: UDP
      rules:
        dns:
        - matchPattern: "*"`);
  expect(yaml).toContain(`    - ports:
      - port: "9153"
        protocol: TCP
`);
  expect(yaml).toContain(`  # api.example.com led to 203.0.113.8.
  # cdn.example.com led to 203.0.113.7, 203.0.113.8.
  -
    toFQDNs:
    - matchName: api.example.com
    - matchName: cdn.example.com
    toPorts:
    - ports:
      - port: "443"
        protocol: TCP`);
  // One without a name stays an address.
  expect(yaml).toContain('198.51.100.1/32');
  expect(yaml).not.toContain('203.0.113.7/32');
  expect(yaml.match(/matchPattern/g)).toHaveLength(1);
  expect(yaml).toContain('# Restart the pods');
  // Nothing is left to replace.
  expect(namesFor(r, k)).toEqual([]);

  // Only what was chosen is used, and what has no chosen name stays.
  const some = ciliumPolicyToYAML(withNames(p, k, new Set(['db.example.com'])));
  expect(some).toContain('matchName: db.example.com');
  expect(some).not.toContain('cdn.example.com');
  expect(some).toContain('203.0.113.8/32');
});

test('a name can be a word that means something to JavaScript', () => {
  const p = policy(dns, rule('a', { toCIDR: ['203.0.113.7/32'] }, '443/TCP'), rule('b', { toFQDNs: ['tostring'] }, '80/TCP'));
  const yaml = ciliumPolicyToYAML(all(p, known({ '203.0.113.7/32': ['constructor', '__proto__'] })));
  expect(yaml).toContain('# constructor led to 203.0.113.7.');
  expect(yaml).toContain('# __proto__ led to 203.0.113.7.');
});

test('the DNS server of the cluster can listen on another port', () => {
  const named = rule('a', { toFQDNs: ['a.example.com'] }, '443/TCP');
  const at = (labels: Record<string, string>, ...ports: string[]) =>
    ruledForNames(policy(rule('dns', { toEndpoints: [{ matchLabels: { ...SYSTEM, ...labels } }] }, ...ports), named))
      .spec.egress?.map((e) => [e.toPorts?.[0].ports.map((p) => p.port).join(), !!e.dnsLookups]);
  expect(at({ 'k8s-app': 'kube-dns' }, '1053/UDP', '1053/TCP', '9153/TCP')).toEqual([['1053,1053', true], ['9153', false], ['443', false]]);
  expect(at({ 'k8s:k8s-app': 'kube-dns' }, 'dns/UDP', 'dns-tcp/TCP', 'metrics/TCP')).toEqual([['dns,dns-tcp', true], ['metrics', false], ['443', false]]);
  expect(at({ 'dns.operator.openshift.io/daemonset-dns': 'default', 'k8s:io.kubernetes.pod.namespace': 'openshift-dns' }, '5353/UDP')).toEqual([['5353', true], ['443', false]]);
  expect(at({ app: 'other' }, '5353/UDP')).toEqual([['5353', false], ['443', false]]);
});

test('the answers of another DNS server count only when the user trusts it', () => {
  const named = rule('a', { toFQDNs: ['a.example.com'] }, '443/TCP');
  const others = [
    rule('x', { toCIDR: ['198.51.100.53/32'] }, '53/UDP'),
    // Any pod can carry the label.
    rule('x', { toEndpoints: [{ matchLabels: { 'k8s-app': 'kube-dns' } }] }, '53/UDP'),
    rule('x', { toEndpoints: [{ matchLabels: { 'k8s-app': 'kube-dns', 'k8s:io.kubernetes.pod.namespace': 'dns' } }] }, '1053/UDP'),
    rule('x', { toEndpoints: dns.toEndpoints, toCIDR: ['198.51.100.53/32'] }, '53/UDP'),
  ];
  for (const x of others) {
    const alone = policy(x, named);
    expect(allowsDns(alone)).toBe(false);
    expect(otherDns(alone)).toEqual([x]);
    expect(ciliumPolicyToYAML(alone)).not.toContain('matchPattern');
    // It stays a plain rule beside the cluster's own.
    expect(ciliumPolicyToYAML(policy(dns, x, named)).match(/matchPattern/g)).toHaveLength(1);
    const trusted = ciliumPolicyToYAML(policy({ ...x, trustedDns: peersKey(x) }, named));
    // Not once the rule is for another server.
    const moved = { ...x, trustedDns: peersKey(x), toCIDR: ['192.0.2.1/32'] };
    expect(allowsDns(policy(moved, named))).toBe(false);
    expect(ciliumPolicyToYAML(policy(moved, named))).not.toContain('matchPattern');
    expect(trusted).toContain('matchPattern: "*"');
    expect(trusted).toContain('# The answers of this DNS server decide');
  }
  expect(otherDns(policy(dns, named))).toEqual([]);
});

test('names typed by hand get what Cilium needs too', () => {
  const yaml = ciliumPolicyToYAML(policy(dns, rule('a', { toFQDNs: ['api.example.com'], toCIDR: ['203.0.113.9/32'], comments: ['a note'] }, '443/TCP')));
  expect(yaml).toContain('- matchPattern: "*"');
  // Cilium takes no other peers beside names, so they are two rules.
  expect(yaml).toContain(`  # a note
  -
    toCIDR:
    - 203.0.113.9/32
    toPorts:
    - ports:
      - port: "443"
        protocol: TCP
  -
    toFQDNs:
    - matchName: api.example.com
    toPorts:`);
  // Without a rule for DNS the file says so. One without peers is left out of it.
  for (const p of [policy(rule('a', { toFQDNs: ['a.b'] }, '443/TCP')), policy(rule('d', {}, '53/UDP'), rule('a', { toFQDNs: ['a.b'] }, '443/TCP'))]) {
    expect(ciliumPolicyToYAML(p)).toContain('# No rule here is for the DNS server.');
  }
  // On the rule for DNS itself, which stays one.
  const own = ciliumPolicyToYAML(policy({ ...dns, toFQDNs: ['a.b'] }));
  expect(own).toContain('- matchPattern: "*"');
  expect(own).not.toContain('No rule here is for the DNS server');
  // Nothing changes without names.
  const plain = policy(dns);
  expect(ruledForNames(plain)).toBe(plain);
});

test('a name that was removed is not commented on', () => {
  const r = all(policy(dns, rule('a', { toCIDR: ['203.0.113.7/32'] }, '443/TCP')), known({ '203.0.113.7/32': ['a.example.com', 'b.example.com'] }));
  const egress = r.spec.egress?.map((e) => (e.toFQDNs ? { ...e, toFQDNs: ['a.example.com'] } : e));
  expect(ciliumPolicyToYAML({ ...r, spec: { ...r.spec, egress } })).not.toContain('b.example.com');
});

test('what cannot be replaced is left alone', () => {
  const a = rule('a', { toCIDR: ['203.0.113.7/32'] }, '443/TCP');
  const names = known({ '203.0.113.7/32': ['api.example.com'] });
  expect(namesFor(policy(a), names)).toBe('no_dns');
  expect(namesFor(policy(dns, a), new Map())).toEqual([]);
  expect(namesFor(policy(dns, a), known({ '203.0.113.7/32': ['api.example.com'] }, false))).toEqual([]);
  // Something is noted about it, or it allows more than the address.
  for (const other of [{ comments: ['unsure'] }, { toEntities: ['host'] }, { toCIDR: ['203.0.113.7/32', '10.0.0.0/8'] }]) {
    expect(namesFor(policy(dns, { ...a, ...other }), names)).toEqual([]);
  }
  // A rule without peers is not in the YAML.
  expect(namesFor(policy(rule('dns', {}, '53/UDP'), a), names)).toBe('no_dns');
  // The DNS server itself: a name for it could never be looked up.
  expect(namesFor(policy(rule('a', { toCIDR: ['203.0.113.7/32'] }, '53/UDP')), names)).toEqual([]);
});

test('names come from the peers of the profile', () => {
  const peer = (ip: string | null, names?: string[], namesTotal?: number) => ({ peer: { ip }, names, namesTotal });
  const p = { dimensions: { network: { peers: [peer('203.0.113.7', ['a.example.com'], 1), peer('2001:db8::7', ['b.example.com'], 9), peer('203.0.113.9', [], 0), peer('203.0.113.10'), peer(null, ['x'], 1)] } } };
  expect([...namesByCidr(p as unknown as WorkloadProfile)]).toEqual([
    ['203.0.113.7/32', { names: ['a.example.com'], all: true }],
    ['2001:db8::7/128', { names: ['b.example.com'], all: false }],
  ]);
});

test('it is known when lookups were missed', () => {
  const saw = (dnsNames: unknown) => sawAllNames({ dimensions: { network: { dnsNames } } } as unknown as WorkloadProfile);
  expect(saw({ mode: 'on', namesComplete: true })).toBe(true);
  for (const d of [null, undefined, { mode: 'on', namesComplete: false }, { mode: 'unavailable', namesComplete: true }, { mode: null, namesComplete: true }]) {
    expect(saw(d)).toBe(false);
  }
});

test('a name that is typed wrong is reported', () => {
  expect(['api.example.com', '_dmarc.example.com', 'a.b.'].every(isValidFqdn)).toBe(true);
  expect(['', '*.example.com', 'a b', 'a..b', 'https://x', 'x'.repeat(64)].some(isValidFqdn)).toBe(false);
  expect(invalidCiliumCidrs(policy(rule('a', { toFQDNs: ['*.example.com'] }, '443/TCP')))).toEqual(['egress rule 1: name "*.example.com"']);
});
