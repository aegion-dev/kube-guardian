import type { NetworkPolicy, NetworkPolicyRule } from '../types/networkPolicy';
import { isValidCidr } from './ipCidr';

/** The editor's NetworkPolicy as YAML, and what stops it from being exported. */

// YAML special characters that require quoting a value
/** Characters that force quoting. Retained from the original rule. */
const YAML_SPECIAL_RE = /[:#'"{}[\],&*?|<>=!%@`\n\r-]/;

/**
 * Values YAML 1.1 resolves to a non-string even though they contain no
 * punctuation. kubectl converts YAML to JSON through a YAML 1.1 parser,
 * and `matchLabels` is `map[string]string`, so an unquoted one is a type
 * error at apply time. All are legal Kubernetes label values.
 */
const YAML11_KEYWORDS = new Set([
  'y', 'yes', 'n', 'no', 'true', 'false', 'on', 'off', 'null', '~',
]);

// Deliberately absent: `.inf`, `-.inf` and `.nan`, which YAML 1.1 also
// resolves to floats. Every form starts with a dot or a sign, and
// Kubernetes requires a label key or value to begin and end
// alphanumeric, so none of them is reachable through this function.
// Recorded so the next reader does not have to re-derive it.

/**
 * Every form YAML 1.1 resolves as a number: decimal, binary, octal
 * (both `0o` and bare-leading-zero), hex, float, exponent, and the
 * sexagesimal `1:30` form. Underscores are digit separators in YAML 1.1.
 *
 * A closed set is why this one can be matched positively rather than
 * guessed at: unlike "all YAML special syntax", the numeric grammar is
 * finite and specified. An IP or CIDR like `10.0.0.20/32` matches none
 * of it — two dots and a slash — so it stays unquoted as before.
 */
const YAML11_NUMERIC_RE =
  /^[-+]?(0b[01_]+|0o[0-7_]+|0[0-7_]+|0x[0-9a-fA-F_]+|[0-9][0-9_]*(\.[0-9_]*)?([eE][-+]?[0-9]+)?|\.[0-9_]+([eE][-+]?[0-9]+)?|[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?)$/;

/**
 * A value safe to emit as a plain (unquoted) YAML scalar.
 *
 * Only the type resolvers are its business: the caller has already
 * applied the punctuation rule, and this answers the separate question
 * of whether YAML would read the text as something other than a string.
 *
 * Both halves are positive matches against closed, specified sets — the
 * YAML 1.1 numeric grammar and its boolean/null keywords — rather than
 * an attempt to enumerate everything YAML can reinterpret. That is the
 * mistake the original punctuation-only rule made, and it missed every
 * resolver: `2`, `1.2`, `0x1f` and `1e5` became numbers, `true`, `no`
 * and `null` became booleans and null. Eleven escapes on the first pass.
 */
function isSafePlainScalar(value: string): boolean {
  if (value === '') return false;
  // A backslash is literal in a plain scalar, so this is legal
  // unquoted — but quoting is the predictable direction and no
  // Kubernetes label value contains one, so nothing is lost.
  if (value.includes('\\')) return false;
  if (YAML11_NUMERIC_RE.test(value)) return false;
  return !YAML11_KEYWORDS.has(value.toLowerCase());
}

export function quoteYamlValue(value: string): string {
  // Both checks, and deliberately additive rather than a replacement.
  // The punctuation test is what already quotes hyphenated names like
  // `deployment-web`, and the allowlist alone would permit those —
  // loosening quoting is an output change, and this fix should only
  // ever tighten it. So: quote if the old rule said to, and also quote
  // anything the allowlist does not vouch for.
  if (!YAML_SPECIAL_RE.test(value) && isSafePlainScalar(value)) {
    return value;
  }
  // Double quotes with backslashes escaped before quotes — the other
  // order would double the backslashes the second pass adds.
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * Whether a rule renders. An empty `from` / `to` matches every peer, so a rule
 * the editor holds with no peers (just added, or its last source removed) is
 * left out of the YAML rather than exported as allow-all; the editor says so
 * on the rule. A direction left with no rendered rules keeps its policyType,
 * which is the deny form.
 */
export function ruleHasPeers(rule: NetworkPolicyRule): boolean {
  return rule.peers.length > 0;
}

/** An IANA service name, the form of a named container port: 1-15 lowercase
 *  letters, digits and inner single hyphens, with at least one letter. */
const PORT_NAME_RE = /^(?=.{1,15}$)(?=.*[a-z])[a-z0-9]+(-[a-z0-9]+)*$/;

/**
 * What `NetworkPolicyPort.port` accepts: a number 1-65535 (or its decimal
 * string, as the editor holds it) or a named port. Anything else, including
 * the empty string a cleared field leaves, makes the API server reject the
 * whole policy.
 */
export function isValidPolicyPort(port: string | number): boolean {
  if (typeof port === 'number') return Number.isInteger(port) && port >= 1 && port <= 65535;
  if (/^[0-9]+$/.test(port)) return isValidPolicyPort(Number(port));
  return PORT_NAME_RE.test(port);
}

/** Every invalid port in the rules that render, as `<direction> rule <n>: port "<value>"`. */
export function invalidPolicyPorts(policy: NetworkPolicy): string[] {
  const out: string[] = [];
  (['ingress', 'egress'] as const).forEach((dir) => {
    (policy.spec[dir] ?? []).forEach((rule, i) => {
      if (!ruleHasPeers(rule)) return;
      rule.ports.filter((p) => !isValidPolicyPort(p.port)).forEach((p) => out.push(`${dir} rule ${i + 1}: port "${p.port}"`));
    });
  });
  return out;
}

/** Every malformed ipBlock CIDR (or `except` entry) in the rules that render,
 *  as `<direction> rule <n>: cidr "<value>"`. Typed values only: the
 *  generators emit peerCIDR output, which always parses. */
export function invalidPolicyCidrs(policy: NetworkPolicy): string[] {
  const out: string[] = [];
  (['ingress', 'egress'] as const).forEach((dir) => {
    (policy.spec[dir] ?? []).forEach((rule, i) => {
      if (!ruleHasPeers(rule)) return;
      rule.peers.forEach(({ ipBlock }) => {
        if (!ipBlock) return;
        if (!isValidCidr(ipBlock.cidr)) out.push(`${dir} rule ${i + 1}: cidr "${ipBlock.cidr}"`);
        (ipBlock.except ?? []).filter((e) => !isValidCidr(e)).forEach((e) => out.push(`${dir} rule ${i + 1}: except "${e}"`));
      });
    });
  });
  return out;
}

/** A port number is written as a plain decimal: a digit string with a leading
 *  zero, bare, is octal to a YAML 1.1 decoder (`0100` reads as 64). A named
 *  port is a string, quoted when YAML would read it as something else (`no`). */
const portValue = (port: string | number): string =>
  typeof port === 'number' || /^[0-9]+$/.test(port) ? String(Number(port)) : quoteYamlValue(port);

/** A peer's selector. No labels is written `{}`, the API's "select all"
 *  (every pod in the namespace, or every namespace), rather than a bare
 *  `matchLabels:` that reads as if something were missing. */
function peerSelectorLines(field: 'podSelector' | 'namespaceSelector', labels: Record<string, string>): string[] {
  const entries = Object.entries(labels);
  if (entries.length === 0) return [`      ${field}: {}`];
  return [
    `      ${field}:`,
    '        matchLabels:',
    ...entries.map(([key, value]) => `          ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`),
  ];
}

export function policyToYAML(policy: NetworkPolicy): string {
  const yaml: string[] = [];

  yaml.push(...yamlComments(policy.warnings));
  yaml.push(`apiVersion: ${quoteYamlValue(policy.apiVersion)}`);
  yaml.push(`kind: ${quoteYamlValue(policy.kind)}`);
  yaml.push('metadata:');
  yaml.push(`  name: ${quoteYamlValue(policy.metadata.name)}`);
  yaml.push(`  namespace: ${quoteYamlValue(policy.metadata.namespace)}`);
  yaml.push('spec:');
  yaml.push('  podSelector:');
  yaml.push(Object.keys(policy.spec.podSelector.matchLabels).length ? '    matchLabels:' : '    matchLabels: {}');
  Object.entries(policy.spec.podSelector.matchLabels).forEach(([key, value]) => {
    yaml.push(`      ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
  });

  if (policy.spec.policyTypes.length > 0) {
    yaml.push('  policyTypes:');
    policy.spec.policyTypes.forEach(type => {
      yaml.push(`  - ${type}`);
    });
  }

  const ingress = (policy.spec.ingress ?? []).filter(ruleHasPeers);
  if (ingress.length > 0) {
    yaml.push('  ingress:');
    ingress.forEach((rule) => {
      yaml.push(...yamlComments(rule.comments, '  '));
      yaml.push('  - from:');
      rule.peers.forEach((peer) => {
        yaml.push('    -');
        if (peer.ipBlock) {
          yaml.push('      ipBlock:');
          yaml.push(`        cidr: ${quoteYamlValue(peer.ipBlock.cidr)}`);
          if (peer.ipBlock.except) {
            yaml.push('        except:');
            peer.ipBlock.except.forEach(e => yaml.push(`        - ${quoteYamlValue(e)}`));
          }
        }
        if (peer.podSelector) yaml.push(...peerSelectorLines('podSelector', peer.podSelector.matchLabels));
        if (peer.namespaceSelector) yaml.push(...peerSelectorLines('namespaceSelector', peer.namespaceSelector.matchLabels));
      });
      if (rule.ports.length > 0) {
        yaml.push('    ports:');
        rule.ports.forEach((port) => {
          yaml.push(`    - protocol: ${quoteYamlValue(port.protocol)}`);
          yaml.push(`      port: ${portValue(port.port)}`);
        });
      }
    });
  }

  const egress = (policy.spec.egress ?? []).filter(ruleHasPeers);
  if (egress.length > 0) {
    yaml.push('  egress:');
    egress.forEach((rule) => {
      yaml.push(...yamlComments(rule.comments, '  '));
      yaml.push('  - to:');
      rule.peers.forEach((peer) => {
        yaml.push('    -');
        if (peer.ipBlock) {
          yaml.push('      ipBlock:');
          yaml.push(`        cidr: ${quoteYamlValue(peer.ipBlock.cidr)}`);
          if (peer.ipBlock.except) {
            yaml.push('        except:');
            peer.ipBlock.except.forEach(e => yaml.push(`        - ${quoteYamlValue(e)}`));
          }
        }
        if (peer.podSelector) yaml.push(...peerSelectorLines('podSelector', peer.podSelector.matchLabels));
        if (peer.namespaceSelector) yaml.push(...peerSelectorLines('namespaceSelector', peer.namespaceSelector.matchLabels));
      });
      if (rule.ports.length > 0) {
        yaml.push('    ports:');
        rule.ports.forEach((port) => {
          yaml.push(`    - protocol: ${quoteYamlValue(port.protocol)}`);
          yaml.push(`      port: ${portValue(port.port)}`);
        });
      }
    });
  }

  return yaml.join('\n');
}

/** Render a list of comment lines as YAML `# ` lines at the given indent. */
export function yamlComments(lines: readonly string[] | undefined, indent = ''): string[] {
  if (!lines || lines.length === 0) return [];
  return lines.map((l) => `${indent}# ${l}`);
}
