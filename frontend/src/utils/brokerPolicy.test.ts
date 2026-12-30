import { describe, expect, test, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

vi.mock('../services/api', () => ({ apiClient: { getPodPolicy: vi.fn() } }));

import { podNames, policyReadFailure, toCiliumPolicy, toNetworkPolicy, type PodPolicy } from './brokerPolicy';
import { ciliumPolicyToYAML, denyWithFirstRule } from './ciliumPolicyYaml';
import { policyToYAML } from './networkPolicyYaml';
import type { PodInfo } from '../types';

// What the Broker generates (its goldens), through the editor and out again:
// nothing may be lost or added on the way.
const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../test/fixtures/generators/networkpolicy');
const goldens = fs.readdirSync(dir).filter((f) => f.endsWith('.golden.yaml') && f !== 'cilium_names.golden.yaml');

/** The comments of a golden, as the Broker sends them: by rule. */
function commentsOf(text: string): PodPolicy['comments'] {
  const out: PodPolicy['comments'] = { header: [], ingress: {}, egress: {} };
  let section: 'ingress' | 'egress' | null = null;
  let rule = -1;
  let held: string[] = [];
  for (const line of text.split('\n')) {
    if (line.startsWith('# ')) out.header.push(line.slice(2));
    else if (/^ {2}(ingress|egress):$/.test(line)) { section = line.trim().slice(0, -1) as 'ingress'; rule = -1; }
    else if (/^ {2}# /.test(line)) held.push(line.slice(4));
    else if (section && /^ {2}-( |$)/.test(line)) {
      rule += 1;
      if (held.length) out[section][rule] = held;
      held = [];
    } else if (/^ {0,2}\S/.test(line)) section = null;
  }
  return out;
}

/** A selector is the same with or without Cilium's `k8s:` in front of its keys. */
const plain = (v: unknown): unknown =>
  Array.isArray(v) ? v.map(plain)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k.replace(/^k8s:/, ''), plain(x)]))
      : v;

test('there are goldens to go by', () => expect(goldens.length).toBeGreaterThan(20));

test.each(goldens)('%s comes out of the editor as it went in', (file) => {
  const text = fs.readFileSync(path.join(dir, file), 'utf8');
  const policy = parse(text);
  const comments = commentsOf(text);
  const made: PodPolicy = { namespace: policy.metadata.namespace, podName: 'web', flows: 1, truncated: false, policy, comments, yaml: text };
  const out = file.startsWith('cilium') ? ciliumPolicyToYAML(toCiliumPolicy(made, 'web')) : policyToYAML(toNetworkPolicy(made, 'web'));
  const want = structuredClone(policy.spec);
  delete want.description;
  // One entry with all ports is the same as one for each.
  for (const r of [...(want.ingress ?? []), ...(want.egress ?? [])]) {
    if (r.toPorts) r.toPorts = [{ ports: r.toPorts.flatMap((t: { ports: unknown[] }) => t.ports) }];
  }
  expect(plain(parse(out).spec)).toEqual(plain(want));
  expect(commentsOf(out)).toEqual(comments);
  expect(parse(out).metadata).toEqual({ name: 'web', namespace: policy.metadata.namespace });
});

describe('a Cilium policy with rules both ways and no enableDefaultDeny', () => {
  const ports = (...list: string[]) => list.map((port) => ({ ports: [{ port, protocol: 'TCP' }] }));
  const made = {
    namespace: 'shop', podName: 'web', flows: 3, truncated: false, yaml: '', comments: { header: [], ingress: {}, egress: {} },
    policy: { spec: {
      endpointSelector: { matchLabels: { 'k8s:app': 'web' } },
      ingress: [{ fromCIDR: ['10.0.0.1/32'], toPorts: ports('8080', '9090') }],
      egress: [{ toCIDR: ['10.0.0.2/32'], toPorts: ports('5432') }],
    } },
  } as PodPolicy;
  test('denies the rest both ways, and a port changes in one list', () => {
    const { spec } = toCiliumPolicy(made, 'web');
    expect(spec.defaultDeny).toEqual({ ingress: true, egress: true });
    expect(spec.ingress?.[0].toPorts).toEqual([{ ports: [{ port: '8080', protocol: 'TCP' }, { port: '9090', protocol: 'TCP' }] }]);
  });
  test('the first rule with a peer turns the switch of its direction on, an unfinished one does not', () => {
    const start = toCiliumPolicy(made, 'web');
    const none = { ...start, spec: { ...start.spec, egress: [], defaultDeny: { ingress: true, egress: false } } };
    const withRule = (peer: object) => ({ ...none, spec: { ...none.spec, egress: [{ id: 'r', ...peer }] } });
    expect(denyWithFirstRule(none, withRule({})).spec.defaultDeny.egress).toBe(false);
    expect(denyWithFirstRule(none, withRule({ toCIDR: ['10.0.0.9/32'] })).spec.defaultDeny.egress).toBe(true);
    // Turned off with rules in it, it stays off.
    expect(denyWithFirstRule(withRule({ toCIDR: ['10.0.0.9/32'] }), withRule({ toCIDR: ['10.0.0.8/32'] })).spec.defaultDeny.egress).toBe(false);
  });
  test('switching one direction off leaves the other denied', () => {
    const policy = toCiliumPolicy(made, 'web');
    expect(ciliumPolicyToYAML(policy)).not.toContain('enableDefaultDeny');
    policy.spec.defaultDeny.ingress = false;
    expect(parse(ciliumPolicyToYAML(policy)).spec.enableDefaultDeny).toEqual({ ingress: false, egress: true });
  });
});

describe('podNames', () => {
  const pod = (pod_name: string) => ({ pod_name }) as PodInfo;
  test('every live pod, or the one there is', () => {
    expect(podNames({ pod: pod('a'), pods: [pod('a'), pod('b')] })).toEqual(['a', 'b']);
    expect(podNames({ pod: pod('a'), pods: [] })).toEqual(['a']);
  });
  test('no more than an address may hold', () => {
    const many = Array.from({ length: 900 }, (_, i) => pod(`web-7d9f8b6c5-${i}`));
    const names = podNames({ pod: many[0], pods: many });
    expect(names.length).toBeGreaterThan(200);
    expect(encodeURIComponent(names.join(',')).length).toBeLessThan(6100);
  });
});

test('a pod without labels gets an empty selector, written as one', () => {
  const made = (policy: unknown) => ({ namespace: 'shop', podName: 'x', flows: 1, truncated: false, yaml: '', comments: { header: [], ingress: {}, egress: {} }, policy }) as PodPolicy;
  expect(parse(policyToYAML(toNetworkPolicy(made({ spec: { podSelector: {}, policyTypes: ['Egress'] } }), 'x'))).spec.podSelector).toEqual({ matchLabels: {} });
  expect(parse(ciliumPolicyToYAML(toCiliumPolicy(made({ spec: { endpointSelector: {} } }), 'x'))).spec.endpointSelector).toEqual({ matchLabels: {} });
});

test('why there is no policy', () => {
  const of = (status: number, data?: unknown) => policyReadFailure({ response: { status, data } });
  expect(of(404)).toMatch(/older than 1\.21\.0/);
  expect(of(403)).toMatch(/may not read/);
  expect(of(503)).toMatch(/busy/);
  expect(of(422, 'kguardian does not record the traffic of shop/web')).toBe('kguardian does not record the traffic of shop/web');
  expect(of(400, 'pods: at most 500')).toContain('pods: at most 500');
  expect(policyReadFailure(new Error('timeout'))).toContain('timeout');
});

test('the internet as one peer stays a network without its private parts', () => {
  const block = { cidr: '0.0.0.0/0', except: ['10.0.0.0/8', '169.254.0.0/16'] };
  const made = (policy: unknown): PodPolicy => ({ namespace: 'shop', podName: 'web', flows: 1, truncated: false, policy, comments: { header: [], ingress: {}, egress: {} }, yaml: '' });
  const cnp = toCiliumPolicy(made({ spec: { endpointSelector: { matchLabels: { 'k8s:app': 'web' } }, egress: [{ toCIDRSet: [block], toPorts: [{ ports: [{ port: '443', protocol: 'TCP' }] }] }] } }), 'web');
  const yaml = ciliumPolicyToYAML(cnp);
  expect(yaml).toMatch(/toCIDRSet:\n {4}- cidr: "?0\.0\.0\.0\/0"?\n {6}except:\n {6}- "?10\.0\.0\.0\/8"?\n {6}- "?169\.254\.0\.0\/16"?/);
  const np = toNetworkPolicy(made({ spec: { podSelector: { matchLabels: { app: 'web' } }, policyTypes: ['Egress'], egress: [{ to: [{ ipBlock: block }], ports: [{ port: 443, protocol: 'TCP' }] }] } }), 'web');
  expect(policyToYAML(np)).toContain('169.254.0.0/16');
});
