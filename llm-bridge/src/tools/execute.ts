import { log } from "../logger.js";
import { TOOL_DEFS } from "./registry.js";
import { brokerGetJSON, auditVerdictsQuery, clusterPolicySupport, BrokerHTTPError } from "./backendClient.js";
import {
  filterByNamespace, compactTrafficSummary, compactPodsSummary, filterAlivePods, compactSvc,
} from "./compaction.js";
import { seccompForPod } from "./generators/seccomp.js";
import { computeQuery, summariseRecommendations, selectPodFromLatest, summariseComputeHistory } from "./compute.js";
import {
  buildQuery, clampToolLimit, trimImagePage, trimProfile, trimProfileDiff, trimProfileList, workloadPath, POSTURE_VALUES,
  UNTRUSTED_NOTE,
} from "./posture.js";
import {
  parseBool, parseDigest, parseEpssMin, parseInUse, parseSeverity, parseSource, parseTier, parseVulnId,
  trimCveList, trimExposure, trimImageVulns, trimSbomPage,
} from "./vulns.js";
import { notChecked, parseTrustVerdict, trimImageTrust, trimSigners } from "./signing.js";
import { policyToYAML, type GeneratedPolicy } from "./generators/networkpolicy.js";
import { withNames } from "./generators/ciliumNames.js";

// In-process tool execution — this IS the assistant now. Each of the original
// 12 tools is a broker fetch + the exact compaction the former mcp-server
// applied, or in-process seccomp generation. The G1 parity test replays
// the shared backend fixtures through executeInProcessTool and asserts broker
// tools match the former Go server's outputs. The compute tools
// (get_pod_compute, get_compute_findings, get_resource_recommendations, get_node_contention) post-date the
// mcp-server and have no golden; they are wiring-checked there and
// unit-tested in compute.test.ts.

const s = (v: unknown): string => (typeof v === "string" ? v : "");
const enc = encodeURIComponent;

/** `GET /pod/policy/{name}`. */
interface PodPolicy extends GeneratedPolicy {
  namespace: string;
  podName: string;
  workloadKind: string | null;
  workloadName: string | null;
  flows: number;
  yaml: string;
}

/** The (namespace, kind, name) workload key every profile tool needs. */
function workloadArgs(a: Record<string, unknown>, tool: string): { namespace: string; kind: string; name: string } {
  const namespace = s(a.namespace).trim();
  const kind = s(a.kind).trim();
  const name = s(a.name).trim();
  if (!namespace || !kind || !name) throw new Error(`${tool} requires namespace, kind and name`);
  return { namespace, kind, name };
}

/** The network dimension of the pod's workload, which has the names it looked up; null when it cannot be read. */
async function networkOf(pod: PodPolicy): Promise<unknown> {
  const [kind, name] = pod.workloadKind && pod.workloadName ? [pod.workloadKind, pod.workloadName] : ["Pod", pod.podName];
  try {
    const profile = (await brokerGetJSON(`${workloadPath(pod.namespace, kind, name)}/profile`)) as { dimensions?: { network?: unknown } } | null;
    return profile?.dimensions?.network ?? null;
  } catch {
    return null; // 404 / error ⇒ not known
  }
}

/** Connections read for a summary. */
const TRAFFIC_ROWS = 5000;

export interface InProcessResult {
  text: string;
  isError: boolean;
}

type Handler = (args: Record<string, unknown>) => Promise<unknown>;

/** What the broker has about one pod. Two namespaces can each have a pod of
 *  the name; without the namespace the broker answers 409 and names them. */
async function ofPod(what: "name" | "traffic" | "syscalls", a: Record<string, unknown>): Promise<unknown> {
  const ns = s(a.namespace);
  const data = await brokerGetJSON(`/pod/${what}/${enc(s(a.pod_name))}${ns ? `?namespace=${enc(ns)}` : ""}`);
  // A broker before 1.21.0 ignores the namespace, and stores system calls
  // without one.
  if (!ns) return data;
  const mine = (r: unknown) => (r as { pod_namespace?: unknown } | null)?.pod_namespace === ns;
  if (Array.isArray(data)) return data.filter((r) => mine(r) || (what === "syscalls" && (r as { pod_namespace?: unknown })?.pod_namespace === ""));
  if (!mine(data)) throw new BrokerHTTPError(404, `/pod/${what}`);
  return data;
}

const handlers: Record<string, Handler> = {
  get_pod_network_traffic: (a) => ofPod("traffic", a),
  get_pod_syscalls: (a) => ofPod("syscalls", a),
  get_pod_details: async (a) => compactPodsSummary(await brokerGetJSON(`/pod/ip/${enc(s(a.ip))}`)),
  get_service_details: async (a) => compactSvc(await brokerGetJSON(`/svc/ip/${enc(s(a.ip))}`)),
  get_cluster_traffic: async (a) => {
    // The broker limits the rows, so it has to filter: after that a quiet
    // namespace may have none left. An older one ignores the parameter.
    const ns = s(a.namespace);
    const data = await brokerGetJSON(`/pod/traffic?limit=${TRAFFIC_ROWS}${ns ? `&namespace=${enc(ns)}` : ""}`);
    const summary = compactTrafficSummary(filterByNamespace(data, ns));
    if (Array.isArray(data) && data.length >= TRAFFIC_ROWS) {
      summary.incomplete = `Only the ${TRAFFIC_ROWS} connections that are newest by first appearance were read. ` +
        "Counts are too low, and pods may be missing. Ask for one namespace, or one pod.";
    }
    if (s(a.namespace)) (summary as Record<string, unknown>).filtered_namespace = s(a.namespace);
    return summary;
  },
  get_cluster_pods: async (a) => {
    // Live rows only: the tool drops dead pods anyway, and on a busy cluster
    // they are most of the table. An older broker ignores the parameter and
    // filterAlivePods still applies.
    const data = await brokerGetJSON(`/pod/info?include_dead=false`);
    return compactPodsSummary(filterAlivePods(filterByNamespace(data, s(a.namespace))));
  },
  get_pod_details_by_name: async (a) => compactPodsSummary(await ofPod("name", a)),
  list_services: async (a) => compactSvc(filterByNamespace(await brokerGetJSON(`/svc/info`), s(a.namespace))),
  get_pods_on_node: async (a) => compactPodsSummary(filterAlivePods(await brokerGetJSON(`/pod/list/${enc(s(a.node))}`))),
  get_audit_verdicts: (a) =>
    brokerGetJSON(`/audit/verdicts${auditVerdictsQuery({
      policy: s(a.policy), namespace: s(a.namespace), verdict: s(a.verdict), direction: s(a.direction),
      limit: typeof a.limit === "number" ? a.limit : undefined, cluster_scoped: a.cluster_scoped === true,
    })}`),
  // The broker generates the policy, for the UI and the CLI as well.
  generate_network_policy: async (a) => {
    const podName = s(a.pod_name);
    const type = s(a.policy_type) || "kubernetes";
    const dnsNames = s(a.dns_names).split(",").map((n) => n.trim()).filter((n) => n !== "").slice(0, 100);
    if (dnsNames.length > 0 && type !== "cilium") {
      throw new Error("dns_names needs policy_type 'cilium': a Kubernetes NetworkPolicy cannot have DNS names");
    }
    const ns = s(a.namespace);
    const made = (await brokerGetJSON(
      `/pod/policy/${enc(podName)}?type=${enc(type)}${ns ? `&namespace=${enc(ns)}` : ""}`,
    ).catch((e: unknown) => {
      if (e instanceof BrokerHTTPError && e.status === 404) {
        throw new Error(`no record of pod ${podName}, or its cluster's broker is older than 1.21.0 and has no policies to give`);
      }
      throw e;
    })) as PodPolicy;
    if (made.flows === 0) throw new Error(`no traffic data found for pod ${podName}`);
    let yaml = made.yaml;
    if (type === "cilium") {
      const named = withNames(made, await networkOf(made), dnsNames);
      if (named !== made) yaml = policyToYAML(named.policy, named.comments);
    }
    // Align with the cluster CNI (issue #1413): never refuse and never
    // silently switch kinds — annotate, so the model (or a scripted
    // caller) sees the mismatch in the result and can self-correct.
    // clusterPolicySupport() degrades to "unknown" on any failure, leaving
    // the output byte-identical to pre-detection behavior (the parity
    // and G2 fixtures pin exactly that).
    const { cni, enforcement } = await clusterPolicySupport();
    const warnings: string[] = [];
    if (type === "cilium" && cni !== "unknown" && cni !== "cilium") {
      warnings.push(
        `# WARNING: cluster CNI detected as '${cni}' — the CiliumNetworkPolicy CRD is likely unavailable here, and only Cilium reads it. A standard Kubernetes NetworkPolicy is the portable kind, but see the enforcement note below before assuming it will take effect.`,
      );
    }
    // The enforcement warning is the one that used to be missing, and
    // its absence let this tool tell an operator to switch to a
    // "policy any CNI enforces" — which does not exist. A NetworkPolicy
    // is enforced only where the CNI enforces policy, and AWS VPC CNI
    // ships with enforcement off, accepting the object and ignoring it.
    if (enforcement === "unenforced") {
      warnings.push(
        `# WARNING: this cluster is NOT enforcing NetworkPolicy (cni '${cni}'). Applying this will succeed and kubectl will show the object, but no traffic will be restricted. On AWS VPC CNI, enable it with --enable-network-policy on the node agent.`,
      );
    } else if (enforcement === "mixed") {
      warnings.push(
        `# WARNING: NetworkPolicy enforcement is inconsistent across nodes in this cluster, so this policy will restrict a pod on one node and not on another depending on where it is scheduled.`,
      );
    }
    return warnings.length > 0 ? `${warnings.join("\n")}\n${yaml}` : yaml;
  },
  // Seccomp is generated in-process from the pod's observed syscalls — no
  // advisor hop. Returned as pretty JSON: the profile (G2-locked to the
  // frontend and advisor-CLI generators) beside the capture tier it was
  // built from. /pod/syscalls carries no tier, so it is read off the pod
  // record; a record that cannot be read leaves the tier unknown, which is
  // never treated as full (seccompForPod).
  generate_seccomp_profile: async (a) => {
    const podName = s(a.pod_name);
    const syscalls = await ofPod("syscalls", a);
    const pod = await ofPod("name", a).catch(() => null); // 404 / error ⇒ tier unknown
    return JSON.stringify(seccompForPod(podName, syscalls, pod), null, 2);
  },
  // --- compute gauges & noisy-neighbour detection ---------------------------
  // The broker computes findings (design D7); these tools only fetch and,
  // for history, summarise. /compute/latest is namespace-scoped (400
  // without a namespace), so get_pod_compute needs both args.
  get_pod_compute: async (a) => {
    const namespace = s(a.namespace);
    const podName = s(a.pod_name);
    if (!namespace || !podName) throw new Error("get_pod_compute requires both namespace and pod_name");
    const latest = await brokerGetJSON(`/compute/latest${computeQuery({ namespace })}`);
    const pod = selectPodFromLatest(latest, podName);
    if (!pod) {
      return {
        namespace, pod_name: podName, containers: [], node: null, history_60m: [],
        note: "no compute samples for this pod — compute sampling may be disabled (compute.enabled=false or the kguardian.dev/compute=off annotation), the pod may not be running, or the name/namespace may be wrong",
      };
    }
    let history: unknown = [];
    if (pod.pod_uid) {
      const h = (await brokerGetJSON(`/compute/history/${enc(pod.pod_uid)}${computeQuery({ minutes: 60 })}`)) as { rows?: unknown };
      history = h?.rows ?? [];
    }
    return {
      namespace, pod_name: podName, pod_uid: pod.pod_uid,
      node: pod.node,
      containers: pod.containers,
      history_60m: summariseComputeHistory(history),
    };
  },
  get_compute_findings: (a) => brokerGetJSON(`/compute/findings${computeQuery({ namespace: s(a.namespace), node: s(a.node) })}`),
  get_resource_recommendations: async (a) =>
    summariseRecommendations(await brokerGetJSON(`/resources/recommendations${computeQuery({ namespace: s(a.namespace) })}`), s(a.name), a.limit),
  get_node_contention: (a) => {
    const node = s(a.node);
    if (!node) throw new Error("get_node_contention requires node");
    const minutes = typeof a.minutes === "number" && a.minutes > 0 ? a.minutes : 5;
    return brokerGetJSON(`/compute/contention${computeQuery({ node, minutes })}`);
  },
  // --- workload security profile & image inventory (#1533) -----------------
  // Every call is count-capped (clampToolLimit) before it reaches the broker
  // and size-capped (fitToBudget) before it reaches the model.
  get_workload_security_profile: async (a) => {
    const w = workloadArgs(a, "get_workload_security_profile");
    try {
      return trimProfile(await brokerGetJSON(`${workloadPath(w.namespace, w.kind, w.name)}/profile`));
    } catch (err) {
      if (err instanceof BrokerHTTPError && err.status === 404) {
        return {
          found: false, ...w,
          note: "kguardian has no data for this workload (no inventory, syscalls, live pods or stored profile). That is unknown, not safe. Check the kind and name are the workload's (e.g. the Deployment, not a pod), or that the controller runs on its nodes.",
        };
      }
      throw err;
    }
  },
  list_workload_profiles: async (a) => {
    const namespace = s(a.namespace).trim();
    const posture = s(a.posture).trim().toLowerCase();
    if (posture && !(POSTURE_VALUES as readonly string[]).includes(posture)) {
      throw new Error(`posture must be one of ${POSTURE_VALUES.join(", ")}`);
    }
    const limit = clampToolLimit(a.limit);
    const page = await brokerGetJSON(`/workloads${buildQuery({ namespace, status: posture, limit })}`);
    return trimProfileList(page, { namespace, posture });
  },
  diff_workload_profile: async (a) => {
    const w = workloadArgs(a, "diff_workload_profile");
    const rev = (v: unknown, field: string): number | undefined => {
      if (v === undefined || v === null || v === "") return undefined;
      if (typeof v !== "number" || !Number.isInteger(v) || v < 1) throw new Error(`${field} must be a revision number >= 1`);
      return v;
    };
    const from = rev(a.from, "from");
    const to = rev(a.to, "to");
    if (from !== undefined && to !== undefined && from >= to) throw new Error("from must be older than to (from < to)");
    try {
      return trimProfileDiff(await brokerGetJSON(`${workloadPath(w.namespace, w.kind, w.name)}/profile/diff${buildQuery({ from, to })}`));
    } catch (err) {
      if (err instanceof BrokerHTTPError && err.status === 404) {
        return {
          found: false, ...w, from: from ?? null, to: to ?? null,
          note: "No diff: the workload has no stored profile versions yet, or a requested revision does not exist. Call get_workload_security_profile to see the latest revision.",
        };
      }
      throw err;
    }
  },
  // --- vulnerabilities, CVE exposure and SBOMs (#1533 P1-7) --------------
  // Digests are regex-validated (sha256:<hex>) before use, so they go into
  // the path as-is: the ':' stays literal, matching the broker's routes.
  get_image_vulnerabilities: async (a) => {
    const digest = parseDigest(a.digest);
    const severity = parseSeverity(a.severity);
    const fixable = parseBool(a.fixable, "fixable");
    const kev = parseBool(a.kev, "kev");
    const epssMin = parseEpssMin(a.epss_min);
    const inUse = parseInUse(a.in_use);
    const tier = parseTier(a.tier);
    const limit = clampToolLimit(a.limit);
    const page = await brokerGetJSON(`/images/${digest}/vulnerabilities${buildQuery({
      severity, fixable: fixable === undefined ? undefined : String(fixable),
      kev: kev === undefined ? undefined : String(kev),
      epss_min: epssMin === undefined ? undefined : String(epssMin),
      in_use: inUse, tier, limit,
    })}`);
    return trimImageVulns(page, { severity, fixable, kev, epssMin, inUse, tier }, limit);
  },
  list_vulnerabilities: async (a) => {
    const namespace = s(a.namespace).trim();
    const severity = parseSeverity(a.severity);
    const kev = parseBool(a.kev, "kev");
    const epssMin = parseEpssMin(a.epss_min);
    const inUse = parseInUse(a.in_use);
    const tier = parseTier(a.tier);
    const limit = clampToolLimit(a.limit);
    // Every filter is the broker's. trimCveList re-applies kev as a guard
    // for an older broker that ignores it.
    const page = await brokerGetJSON(`/vulnerabilities${buildQuery({
      namespace, severity,
      kev: kev === undefined ? undefined : String(kev),
      epss_min: epssMin === undefined ? undefined : String(epssMin),
      in_use: inUse, tier, limit,
    })}`);
    return trimCveList(page, { namespace, severity, kev, epssMin, inUse, tier }, limit, limit);
  },
  explain_cve_exposure: async (a) => {
    const id = parseVulnId(a.id);
    const w = typeof a.window_hours === "number" && Number.isFinite(a.window_hours)
      ? Math.min(720, Math.max(1, Math.floor(a.window_hours))) : undefined;
    try {
      return trimExposure(await brokerGetJSON(`/vulnerabilities/${enc(id)}/exposure${buildQuery({ window_hours: w })}`));
    } catch (err) {
      if (err instanceof BrokerHTTPError && err.status === 404) {
        return {
          found: false, id,
          note: `No image in the inventory has a vulnerability report listing ${id}. That is not proof the cluster is unaffected: images no source has scanned are unknown. ${UNTRUSTED_NOTE}`,
        };
      }
      throw err;
    }
  },
  get_image_sbom: async (a) => {
    const digest = parseDigest(a.digest);
    const source = parseSource(a.source);
    const limit = clampToolLimit(a.limit);
    return trimSbomPage(await brokerGetJSON(`/images/${digest}/sbom${buildQuery({ source, limit })}`));
  },
  // --- image signatures and ImageTrustPolicy (#1533 P2) ------------------
  get_image_signers: async (a) => {
    const digest = parseDigest(a.digest);
    try {
      return trimSigners(await brokerGetJSON(`/images/${digest}/attestation`));
    } catch (err) {
      if (err instanceof BrokerHTTPError && err.status === 404) return notChecked(digest);
      throw err;
    }
  },
  explain_image_trust: async (a) => {
    const namespace = s(a.namespace).trim();
    const workloadKind = s(a.workload_kind).trim();
    const workloadName = s(a.workload_name).trim();
    const verdict = parseTrustVerdict(a.verdict);
    const limit = clampToolLimit(a.limit);
    const page = await brokerGetJSON(`/image-trust${buildQuery({
      namespace, workload_kind: workloadKind, workload_name: workloadName, verdict, limit,
    })}`);
    return trimImageTrust(page, { namespace, workloadKind, workloadName, verdict });
  },
  get_image_inventory: async (a) => {
    const namespace = s(a.namespace).trim();
    const repository = s(a.repository).trim();
    const limit = clampToolLimit(a.limit);
    const page = await brokerGetJSON(`/images${buildQuery({ namespace, repository, limit })}`);
    return trimImagePage(page, { namespace, repository });
  },
};

const KNOWN = new Set(TOOL_DEFS.map((t) => t.name));

/** Execute a tool in-process. Generation tools return YAML/JSON text; broker
 *  tools return compacted JSON serialized to a string — matching what the LLM
 *  received when tools ran via the former mcp-server. Errors become an
 *  is-error result, not a throw, so one failing tool never aborts the
 *  model's tool round. */
export async function executeInProcessTool(name: string, args: Record<string, unknown>): Promise<InProcessResult> {
  if (!KNOWN.has(name)) {
    return { text: `unknown tool: ${name}`, isError: true };
  }
  try {
    const out = await handlers[name](args ?? {});
    const text = typeof out === "string" ? out : JSON.stringify(out);
    return { text, isError: false };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    log.error(`tool ${name} failed:`, msg);
    return { text: `error executing ${name}: ${msg}`, isError: true };
  }
}
