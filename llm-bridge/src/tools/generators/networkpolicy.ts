import { Document, isNode, visit } from "yaml";

// The Broker generates the policies (broker/src/netpol). What is left here is
// for the DNS names a user picks (ciliumNames.ts): they change the policy, so
// it has to be written as YAML again.

// YAML comments emitted beside a policy. The policy object cannot carry them,
// so the Broker returns them separately and policyToYAML splices them in.
// Lines are stored without the leading "# ". Rule comments are keyed by the
// index of the emitted rule in spec.ingress / spec.egress.
export interface PolicyComments {
  header: string[];
  ingress: Record<number, string[]>;
  egress: Record<number, string[]>;
}

/** The parts of `GET /pod/policy/{name}` that DNS names change. */
export interface GeneratedPolicy {
  policy: Record<string, unknown>;
  comments: PolicyComments;
}

export function hasComments(c: PolicyComments | undefined): boolean {
  return !!c && (c.header.length > 0 || Object.keys(c.ingress).length > 0 || Object.keys(c.egress).length > 0);
}

// ---- Addresses ---------------------------------------------------------------
//
// The CIDR of one address, in the canonical text the Broker uses, so that the
// addresses names led to compare equal to those in the policy.

// Strict dotted quad. Leading zeros are rejected as octal-ambiguous, matching
// Go's net.ParseIP (which has rejected them since 1.17).
const IPV4_OCTET_RE = /^(0|[1-9]\d{0,2})$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;

/** Parse a dotted quad into its four octets, or null. */
function parseIPv4(ip: string): number[] | null {
  const octets = ip.split(".");
  if (octets.length !== 4) return null;
  const out: number[] = [];
  for (const octet of octets) {
    if (!IPV4_OCTET_RE.test(octet)) return null;
    const n = Number(octet);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** Parse an IPv6 literal into its eight 16-bit groups, or null. */
function parseIPv6(ip: string): number[] | null {
  // A zone ID scopes an address to one interface; it is not addressable from
  // another host and so is never a valid policy peer.
  if (ip.includes("%")) return null;

  const halves = ip.split("::");
  if (halves.length > 2) return null; // "::" may appear at most once
  const compressed = halves.length === 2;

  // Groups written out explicitly, split across the two sides of any "::".
  const sides: number[][] = [[], []];
  for (let i = 0; i < halves.length; i++) {
    if (halves[i] === "") continue; // the empty side of a leading/trailing "::"
    const segments = halves[i].split(":");
    for (let j = 0; j < segments.length; j++) {
      const segment = segments[j];
      if (segment.includes(".")) {
        // A dotted quad is only legal as the very last group of the address,
        // where it occupies the final two 16-bit groups.
        if (i !== halves.length - 1 || j !== segments.length - 1) return null;
        const quad = parseIPv4(segment);
        if (quad === null) return null;
        sides[i].push((quad[0] << 8) | quad[1], (quad[2] << 8) | quad[3]);
        continue;
      }
      if (!IPV6_GROUP_RE.test(segment)) return null;
      sides[i].push(parseInt(segment, 16));
    }
  }

  const [head, tail] = sides;
  if (!compressed) return head.length === 8 ? head : null;
  // "::" must stand in for at least one omitted group.
  const omitted = 8 - head.length - tail.length;
  if (omitted < 1) return null;
  return [...head, ...new Array<number>(omitted).fill(0), ...tail];
}

// Serialize eight groups to the RFC 5952 canonical form, matching Go's
// net.IP.String(): lowercase, no leading zeros, longest run of two or more zero
// groups collapsed to "::". A single zero group is never collapsed.
function formatIPv6(groups: number[]): string {
  let bestStart = -1;
  let bestLen = 1; // a run must exceed one group to be worth collapsing
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    // Strictly greater, so the leftmost of two equal-length runs wins.
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }

  const hex = (g: number) => g.toString(16);
  if (bestStart === -1) return groups.map(hex).join(":");
  const head = groups.slice(0, bestStart).map(hex).join(":");
  const tail = groups.slice(bestStart + bestLen).map(hex).join(":");
  return `${head}::${tail}`;
}

// An IPv4-mapped address (::ffff:a.b.c.d) is an IPv4 address in IPv6 clothing.
// Go's To4() unwraps it, so HostCIDR gives it a /32 and prints it as a dotted
// quad; we match that. The Controller un-maps these before they reach the
// database, so this is defence in depth - but defence in depth that disagreed
// with the reference implementation would be worthless.
function mappedIPv4(groups: number[]): string | null {
  for (let i = 0; i < 5; i++) if (groups[i] !== 0) return null;
  if (groups[5] !== 0xffff) return null;
  return [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join(".");
}

// peerCIDR - the canonical single-host CIDR for an observed peer, or null when
// the address does not parse. Callers DROP the rule on null rather than fall
// back to a malformed CIDR: kube-apiserver validates every ipBlock and rejects
// the whole policy if one fails to parse, so a single bad observed row would
// otherwise take every legitimate rule down with it. Dropping fails closed -
// the peer we could not describe is simply not allowed.
export function peerCIDR(ip: string): string | null {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return `${v4.join(".")}/32`;

  const groups = parseIPv6(ip);
  if (groups === null) return null;

  const mapped = mappedIPv4(groups);
  if (mapped !== null) return `${mapped}/32`;
  return `${formatIPv6(groups)}/128`;
}

// Words a YAML 1.1 decoder reads as a boolean or null. kubectl converts YAML
// to JSON through a 1.1 parser, and the `yaml` package emits YAML 1.2, where
// y/yes/n/no/on/off are plain strings: a port name `on` would reach the API
// server as `true`. So they are quoted.
const YAML11_WORDS = /^(y|yes|n|no|on|off|true|false|null|~)$/i;
// Numbers there, though not in YAML 1.2: 1_000 and 0b1.
const YAML11_NUMBERS = /^[-+]?(0b[01_]+|0x[\da-f_]+|\d[\d_]*(\.[\d_]*)?(e[-+]?\d+)?)$/i;

function quoteYaml11Words(doc: Document): void {
  visit(doc, {
    Scalar(key, node) {
      if (key !== "key" && typeof node.value === "string" && (YAML11_WORDS.test(node.value) || YAML11_NUMBERS.test(node.value))) node.type = "QUOTE_DOUBLE";
    },
  });
}

/**
 * Serialize a generated policy object to YAML for the tool response: the
 * `yaml` package's output with YAML 1.1 boolean/null words quoted, and the
 * comments (if any) attached to the document / rule nodes so the emitter
 * renders them as `# ...` lines above the header / rule.
 */
export function policyToYAML(policy: Record<string, unknown>, comments?: PolicyComments): string {
  if (!hasComments(comments)) {
    const plain = new Document(policy);
    quoteYaml11Words(plain);
    return plain.toString();
  }
  const c = comments as PolicyComments;
  const doc = new Document(policy);
  quoteYaml11Words(doc);
  const asComment = (lines: string[]) => lines.map((l) => ` ${l}`).join("\n");
  if (c.header.length > 0) doc.commentBefore = asComment(c.header);
  for (const dir of ["ingress", "egress"] as const) {
    for (const [idx, lines] of Object.entries(c[dir])) {
      const node = doc.getIn(["spec", dir, Number(idx)], true);
      if (isNode(node)) node.commentBefore = asComment(lines);
    }
  }
  return doc.toString();
}
