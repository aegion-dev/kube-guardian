import type { CiliumCIDRSet, CiliumEgressRule, CiliumIngressRule, CiliumNetworkPolicy } from '../types/ciliumPolicy';
import { ciliumRuleHasPeers, isValidFqdn, ruledForNames } from './ciliumNames';
import { isValidCidr } from './ipCidr';
import { quoteYamlValue, yamlComments } from './networkPolicyYaml';

/** The editor's CiliumNetworkPolicy as YAML, and what stops it from being exported. */

export { ciliumRuleHasPeers };

/** A Cilium `toPorts` port: 0-65535 (0 is any port) or a named port. */
export function isValidCiliumPort(port: string): boolean {
  return /^[0-9]+$/.test(port) ? Number(port) <= 65535 : /^(?=.{1,15}$)(?=.*[a-z])[a-z0-9]+(-[a-z0-9]+)*$/.test(port);
}

/**
 * Every port the CRD rejects in the rules that render, as
 * `<direction> rule <n>: port "<value>"`. Cilium takes 0-65535 (0 is any
 * port) or a named port. The editor's port field is free text, and nothing in
 * it says an empty field means "any port", so empty is flagged, not guessed.
 */
export function invalidCiliumPorts(policy: CiliumNetworkPolicy): string[] {
  const out: string[] = [];
  (['ingress', 'egress'] as const).forEach((dir) => {
    (policy.spec[dir] ?? []).forEach((rule: CiliumIngressRule | CiliumEgressRule, i) => {
      if (!ciliumRuleHasPeers(rule)) return;
      (rule.toPorts ?? []).flatMap((r) => r.ports).filter((p) => !isValidCiliumPort(p.port))
        .forEach((p) => out.push(`${dir} rule ${i + 1}: port "${p.port}"`));
    });
  });
  return out;
}

/** Every malformed CIDR and DNS name in the rules that render, as
 *  `<direction> rule <n>: cidr "<value>"`. Typed values only (see invalidPolicyCidrs). */
export function invalidCiliumCidrs(policy: CiliumNetworkPolicy): string[] {
  const out: string[] = [];
  (['ingress', 'egress'] as const).forEach((dir) => {
    (policy.spec[dir] ?? []).forEach((rule: CiliumIngressRule | CiliumEgressRule, i) => {
      if (!ciliumRuleHasPeers(rule)) return;
      const r = rule as CiliumIngressRule & CiliumEgressRule;
      [...(r.fromCIDR ?? []), ...(r.toCIDR ?? [])].filter((c) => !isValidCidr(c))
        .forEach((c) => out.push(`${dir} rule ${i + 1}: cidr "${c}"`));
      (r.toFQDNs ?? []).filter((n) => !isValidFqdn(n))
        .forEach((n) => out.push(`${dir} rule ${i + 1}: name "${n}"`));
    });
  });
  return out;
}

function cidrSet(field: string, sets: CiliumCIDRSet[] | undefined): string[] {
  if (!sets?.length) return [];
  return [`    ${field}:`, ...sets.flatMap((s) => [
    `    - cidr: ${quoteYamlValue(s.cidr)}`,
    ...(s.except?.length ? ['      except:', ...s.except.map((e) => `      - ${quoteYamlValue(e)}`)] : []),
  ])];
}

/** A numeric port as a plain decimal (`0080` → `80`); names as typed. */
const ciliumPortValue = (port: string): string => (/^[0-9]+$/.test(port) ? String(Number(port)) : port);

/**
 * The first rule of a direction that names a peer denies the rest of that
 * direction, as it does in Cilium. The switch then says so, and can be turned off.
 */
export function denyWithFirstRule(before: CiliumNetworkPolicy, next: CiliumNetworkPolicy): CiliumNetworkPolicy {
  const allows = (p: CiliumNetworkPolicy, d: 'ingress' | 'egress') => (p.spec[d] ?? []).some(ciliumRuleHasPeers);
  const first = (d: 'ingress' | 'egress') => next.spec.defaultDeny[d] || (!allows(before, d) && allows(next, d));
  return { ...next, spec: { ...next.spec, defaultDeny: { ingress: first('ingress'), egress: first('egress') } } };
}

export function ciliumPolicyToYAML(edited: CiliumNetworkPolicy): string {
  const policy = ruledForNames(edited);
  const yaml: string[] = [];

  yaml.push(...yamlComments(policy.warnings));
  yaml.push(`apiVersion: ${quoteYamlValue(policy.apiVersion)}`);
  yaml.push(`kind: ${quoteYamlValue(policy.kind)}`);
  yaml.push('metadata:');
  yaml.push(`  name: ${quoteYamlValue(policy.metadata.name)}`);
  yaml.push(`  namespace: ${quoteYamlValue(policy.metadata.namespace)}`);
  yaml.push('spec:');

  // Endpoint selector
  yaml.push('  endpointSelector:');
  yaml.push(Object.keys(policy.spec.endpointSelector.matchLabels).length ? '    matchLabels:' : '    matchLabels: {}');
  Object.entries(policy.spec.endpointSelector.matchLabels).forEach(([key, value]) => {
    yaml.push(`      ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
  });

  const ingress = (policy.spec.ingress ?? []).filter(ciliumRuleHasPeers);
  const egress = (policy.spec.egress ?? []).filter(ciliumRuleHasPeers);

  // Left out, Cilium denies the rest in each direction that has a rule. Written
  // when that is not what the switches say, and then for both directions.
  const { defaultDeny } = policy.spec;
  if (defaultDeny.ingress !== ingress.length > 0 || defaultDeny.egress !== egress.length > 0) {
    yaml.push('  enableDefaultDeny:');
    yaml.push(`    ingress: ${defaultDeny.ingress}`);
    yaml.push(`    egress: ${defaultDeny.egress}`);
  }

  // The CRD requires an ingress or egress section (spec anyOf), and Cilium's
  // form for "deny this direction, allow nothing" is a single empty rule.
  const denyOnly = (dir: 'ingress' | 'egress') => policy.spec.defaultDeny[dir] && (dir === 'ingress' ? ingress : egress).length === 0;

  // Ingress rules
  if (denyOnly('ingress')) {
    yaml.push('  ingress:');
    yaml.push('  - {}');
  } else if (ingress.length > 0) {
    yaml.push('  ingress:');
    ingress.forEach((rule) => {
      yaml.push(...yamlComments(rule.comments, '  '));
      yaml.push('  -');
      if (rule.fromEntities && rule.fromEntities.length > 0) {
        yaml.push('    fromEntities:');
        // Entity names are a fixed lowercase/hyphen vocabulary; quoteYamlValue
        // would needlessly quote the hyphen in remote-node.
        rule.fromEntities.forEach((entity) => {
          yaml.push(`    - ${entity}`);
        });
      }
      if (rule.fromEndpoints && rule.fromEndpoints.length > 0) {
        yaml.push('    fromEndpoints:');
        rule.fromEndpoints.forEach((ep) => {
          yaml.push(Object.keys(ep.matchLabels).length ? '    - matchLabels:' : '    - matchLabels: {}');
          Object.entries(ep.matchLabels).forEach(([key, value]) => {
            yaml.push(`        ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
          });
        });
      }
      yaml.push(...cidrSet('fromCIDRSet', rule.fromCIDRSet));
      if (rule.fromCIDR && rule.fromCIDR.length > 0) {
        yaml.push('    fromCIDR:');
        rule.fromCIDR.forEach((cidr) => {
          yaml.push(`    - ${quoteYamlValue(cidr)}`);
        });
      }
      if (rule.toPorts && rule.toPorts.length > 0) {
        yaml.push('    toPorts:');
        rule.toPorts.forEach((portRule) => {
          yaml.push('    - ports:');
          portRule.ports.forEach((pp) => {
            yaml.push(`      - port: "${ciliumPortValue(pp.port)}"`);
            yaml.push(`        protocol: ${pp.protocol}`);
          });
        });
      }
    });
  }

  // Egress rules
  if (denyOnly('egress')) {
    yaml.push('  egress:');
    yaml.push('  - {}');
  } else if (egress.length > 0) {
    yaml.push('  egress:');
    egress.forEach((rule) => {
      yaml.push(...yamlComments(rule.comments, '  '));
      yaml.push('  -');
      if (rule.toEntities && rule.toEntities.length > 0) {
        yaml.push('    toEntities:');
        // Entity names are a fixed lowercase/hyphen vocabulary; quoteYamlValue
        // would needlessly quote the hyphen in remote-node.
        rule.toEntities.forEach((entity) => {
          yaml.push(`    - ${entity}`);
        });
      }
      if (rule.toEndpoints && rule.toEndpoints.length > 0) {
        yaml.push('    toEndpoints:');
        rule.toEndpoints.forEach((ep) => {
          yaml.push(Object.keys(ep.matchLabels).length ? '    - matchLabels:' : '    - matchLabels: {}');
          Object.entries(ep.matchLabels).forEach(([key, value]) => {
            yaml.push(`        ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
          });
        });
      }
      yaml.push(...cidrSet('toCIDRSet', rule.toCIDRSet));
      if (rule.toCIDR && rule.toCIDR.length > 0) {
        yaml.push('    toCIDR:');
        rule.toCIDR.forEach((cidr) => {
          yaml.push(`    - ${quoteYamlValue(cidr)}`);
        });
      }
      if (rule.toFQDNs && rule.toFQDNs.length > 0) {
        yaml.push('    toFQDNs:');
        rule.toFQDNs.forEach((name) => {
          yaml.push(`    - matchName: ${quoteYamlValue(name)}`);
        });
      }
      if (rule.toPorts && rule.toPorts.length > 0) {
        yaml.push('    toPorts:');
        rule.toPorts.forEach((portRule) => {
          yaml.push('    - ports:');
          portRule.ports.forEach((pp) => {
            yaml.push(`      - port: "${ciliumPortValue(pp.port)}"`);
            yaml.push(`        protocol: ${pp.protocol}`);
          });
          if (rule.dnsLookups) {
            yaml.push('      rules:', '        dns:', '        - matchPattern: "*"');
          }
        });
      }
    });
  }

  return yaml.join('\n');
}
