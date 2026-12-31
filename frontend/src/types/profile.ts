import type { AttackPath } from './attackPath';

/**
 * Workload Security Profile — the broker's read model (contract v1,
 * `GET /workloads`, `…/profile`, `…/profile/versions`, `…/profile/diff`).
 *
 * Contract conventions the UI must keep:
 *  - every field is present;
 *  - `null` = unknown / not configured / no data yet. Never render it as 0,
 *    "none", "ok" or false;
 *  - `[]` = known to be empty.
 */

export type PostureStatus = 'ok' | 'warn' | 'risk' | 'unknown';
export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingTier = 'P0' | 'P1' | 'P2';
export type DimensionName = 'network' | 'syscalls' | 'podSecurity' | 'images' | 'compute' | 'rbac';
/** A finding's dimension: a core one, or `drift` (contract section 2.8) or `runtime` (2.10), which never set posture. */
export type FindingDimension = DimensionName | 'drift' | 'runtime';
export type PssLevel = 'privileged' | 'baseline' | 'restricted';
export type LevelConfidence = 'confirmed' | 'upper_bound';

/**
 * Rollup (contract v1.2: no numeric score). Status is the worst known
 * dimension status, derived from findings; `coverage` is the share of the
 * weighted dimensions that have a known status.
 */
export interface Posture {
  status: PostureStatus;
  coverage: number;
  /** Dimensions whose status is unknown (excluded, never counted as clean). */
  unknownDimensions: DimensionName[];
}

/** Why the rollup is what it is: one line per contributing dimension. */
export interface PostureReason {
  dimension: DimensionName;
  status: PostureStatus;
  message: string;
}

export interface DimensionBrief {
  status: PostureStatus;
}

interface WorkloadListItemBase {
  clusterId: string;
  namespace: string;
  kind: string;
  name: string;
  /** The snapshotter's most recent failed attempt (Broker 1.20+); beside a computed profile, the profile fields are the last good one. */
  lastError?: string | null;
  failedAt?: string | null;
}

/** A `GET /workloads` item with a stored profile snapshot. */
export interface ComputedWorkloadListItem extends WorkloadListItemBase {
  revision: number;
  contentHash: string;
  computedAt: string;
  lastChangedAt: string;
  posture: Posture;
  dimensions: {
    network: DimensionBrief;
    syscalls: DimensionBrief;
    podSecurity: DimensionBrief & { level: PssLevel | null; levelConfidence: LevelConfidence | null };
    images: DimensionBrief & { runningDigests: number | null; mixedDigests: boolean | null };
    compute: DimensionBrief;
    /** Absent from a broker before contract v1.11. */
    rbac?: DimensionBrief & { findings: number | null };
  };
  findingCounts: Record<FindingSeverity, number>;
}

/**
 * A `GET /workloads` item whose every snapshot attempt failed (Broker 1.20+):
 * no profile fields on the wire, only the failure. `computedAt === null` is
 * the discriminant, so a reader must check it before touching the posture.
 */
export interface FailedWorkloadListItem extends WorkloadListItemBase {
  revision: null;
  contentHash: null;
  computedAt: null;
  lastChangedAt: null;
  posture?: undefined;
  dimensions?: undefined;
  findingCounts?: undefined;
}

export type WorkloadListItem = ComputedWorkloadListItem | FailedWorkloadListItem;

export interface WorkloadListPage {
  items: WorkloadListItem[];
  nextAfter: string | null;
}

export interface Finding {
  id: string;
  dimension: FindingDimension;
  severity: FindingSeverity;
  tier: FindingTier | null;
  title: string;
  detail: string;
  container: string | null;
}

export interface Reason {
  code: string;
  message: string;
}

export interface Coverage {
  level: 'full' | 'partial' | 'none';
  fraction: number | null;
  observedSince: string | null;
  note: string;
}

/** §2.1 — the envelope every dimension carries (v1.2: no score). */
export interface DimensionEnvelope {
  status: PostureStatus;
  coverage: Coverage;
  reasons: Reason[];
}

export interface ContainerSecurityContext {
  privileged: boolean | null;
  allowPrivilegeEscalation: boolean | null;
  runAsNonRoot: boolean | null;
  runAsUser: number | null;
  runAsGroup: number | null;
  readOnlyRootFilesystem: boolean | null;
  /** Names of settings with a password, key or token in plain text. Absent or null: not reported. */
  plainSecrets?: string[] | null;
  capabilitiesAdd: string[] | null;
  capabilitiesDrop: string[] | null;
  seccompProfileType: string | null;
}

export interface FailingCheck {
  check: string;
  level: 'baseline' | 'restricted';
  field: string;
  value: unknown;
  message: string;
}

export interface PodSecurityContainer {
  name: string;
  kind: string;
  source: 'running' | 'last_known';
  digest: string;
  securityContext: ContainerSecurityContext;
  level: PssLevel | null;
  failing: FailingCheck[];
}

export interface PodSecurityDimension extends DimensionEnvelope {
  pssVersion: string;
  level: PssLevel | null;
  levelConfidence: LevelConfidence | null;
  unevaluatedChecks: string[];
  pod: {
    /** Whether any pod-level fields have been reported. */
    known: boolean;
    /** Pod-level failing checks (contract v1.1); the workload level accounts for them. */
    failing: FailingCheck[];
    serviceAccountName: string | null;
    automountServiceAccountToken: boolean | null;
    /** Decides when the one above is unset. Absent from an older Broker, null from an older Controller. */
    serviceAccountTokenMounted?: boolean | null;
    hostNetwork: boolean | null;
    hostPID: boolean | null;
    hostIPC: boolean | null;
    hostUsers: boolean | null;
    securityContext: {
      runAsNonRoot: boolean | null;
      runAsUser: number | null;
      runAsGroup: number | null;
      fsGroup: number | null;
      seccompProfileType: string | null;
    };
  } | null;
  containers: PodSecurityContainer[];
  /** Containers with inventory rows but no recent report; not evaluated. */
  staleContainers: Array<{ name: string; kind: string; digest: string; lastSeen: string }>;
  recommendation: {
    recommendation: true;
    targetLevel: PssLevel;
    format: string;
    yaml: string;
    caveats: string[];
  } | null;
}

export interface NetworkPeer {
  direction: 'ingress' | 'egress';
  protocol: string;
  port: number | null;
  peer: {
    kind: 'pod' | 'service' | 'node' | 'external' | 'unresolved';
    namespace: string | null;
    workloadKind: string | null;
    workloadName: string | null;
    name: string | null;
    ip: string | null;
  };
  /** Names it looked up that led to this address: the latest few. Missing from an older Broker. */
  names?: string[];
  namesTotal?: number;
  flows: number;
  firstSeen: string;
  lastSeen: string;
}

export interface AppliedSide {
  state: 'restricted' | 'open' | 'unknown';
  /** `Kind/name`, at most 10. */
  policies: string[];
  /** Why it is open or unknown. */
  reason: string;
}

export interface AppliedPolicies {
  ingress: AppliedSide;
  egress: AppliedSide;
  cniEnforcement: string;
  pods: number;
  reportedAt: string;
}

export type WayInScope = 'public' | 'private' | 'unknown';

/** One thing that opens a workload to addresses outside the cluster. */
export interface WayIn {
  kind: string;
  /** `Kind/name` of the object that opens it. */
  name: string;
  /** The Gateway, as `namespace/name`. */
  through: string;
  ports: string[];
  addresses: string[];
  hosts: string[];
  scope: WayInScope;
  /** The load balancer lets in listed address ranges only. */
  limited: boolean;
  /** Ports, addresses and hosts that are not listed. */
  more?: number;
}

export interface OutsideAccess {
  /** `none`: no way in was found, which does not mean there is none. */
  state: 'open' | 'none' | 'unknown';
  ways: WayIn[];
  /** Why it is unknown, or why there may be more ways in. */
  reason: string;
  pods: number;
  reportedAt: string;
}

/** Names its containers looked up (`controller.dnsNames`). */
export interface DnsNames {
  /** Null when none of its nodes reported lately. */
  mode: 'on' | 'unavailable' | null;
  /** The last looked up first. */
  names: Array<{ name: string; addresses: string[]; addressesTotal: number; firstSeen: string; lastSeen: string }>;
  namesTotal: number;
  /** False when there were more than are kept, or some were lost. */
  namesComplete: boolean;
}

export interface NetworkDimension extends DimensionEnvelope {
  summary: {
    ingress: { peers: number; external: number; ports: string[] };
    egress: { peers: number; external: number; ports: string[] };
  };
  peers: NetworkPeer[];
  truncated: boolean;
  policy: {
    audit: {
      policies: Array<{ namespace: string; name: string }>;
      allow: number;
      wouldDeny: number;
      lastVerdictAt: string;
      windowHours: number;
    } | null;
    /** Applied policies over the live pods; null until the inventory reports them (an older Broker always sends null). */
    enforced: AppliedPolicies | null;
  };
  /** Null until it is reported; missing from an older Broker. */
  outsideAccess?: OutsideAccess | null;
  /** Null when it was never watched for them; missing from an older Broker. */
  dnsNames?: DnsNames | null;
}

export interface SyscallsDimension extends DimensionEnvelope {
  observed: { syscallCount: number; hash: string; architectures: string[]; updatedAt: string } | null;
  capture: { level: string; complete: boolean; incompletePods: number } | null;
  cr: {
    name: string;
    defaultAction: string;
    mode: 'enforce' | 'audit';
    syscallCount: number;
    inSync: boolean;
    missing: string[];
    extra: string[];
    /** The Broker's node-status count: nodes that reported this CR recently. */
    distribution: { ready: number; total: number; state: string };
    /** The CR's own status.distribution (every node the controller counts), when the Broker mirrors it. */
    statusDistribution?: { ready: number; total: number; state: string } | null;
  } | null;
  denials: { total: number; syscalls: string[]; lastSeen: string | null } | null;
}

export interface ImageDigestRow {
  digest: string;
  imageRef: string;
  state: 'running' | 'waiting' | 'terminated' | null;
  stateReason: string | null;
  ranAsInit: boolean;
  lastPodName: string | null;
  firstSeen: string;
  lastSeen: string;
}

export interface ImageContainer {
  name: string;
  kind: string;
  mixedDigests: boolean;
  /** No digest of this container has been reported recently. */
  stale: boolean;
  running: ImageDigestRow[];
  previous: ImageDigestRow[];
}

/** A verified signer as the profile lists it (only signers with an identity). */
export interface ProfileSigner {
  signerKind: 'keyless' | 'key' | string;
  issuer?: string | null;
  san?: string | null;
  keyName?: string | null;
  keyFingerprint?: string | null;
}

/** One verified build record (SLSA provenance) and who signed it. */
export interface ProfileBuild {
  builderId?: string | null;
  sourceRepo?: string | null;
  sourceCommit?: string | null;
  issuer?: string | null;
  san?: string | null;
  keyFingerprint?: string | null;
}

/** `dimensions.images.supplyChain` (contract v1.8, section 2.6). */
export interface SupplyChainDimension {
  /** not_configured: signature discovery is off in the deployment (neither unknown nor not checked). */
  status?: 'configured' | 'not_configured' | string;
  /** Worst over the current digests: invalid, unsigned, key_signed, unknown, verified; or not_configured. */
  verdict: string;
  /** Of the worst digest: not_checked (never checked), no_signer_identity, a discovery reason, ... */
  reason: string | null;
  container: string | null;
  digest: string | null;
  checkedAt: string | null;
  signers: ProfileSigner[];
  signersOmitted?: number;
  counts: { verified: number; keySigned: number; unsigned: number; invalid: number; unknown: number; notChecked: number };
  digests?: Array<{ container: string; digest: string; verdict: string | null; reason: string | null; signers: ProfileSigner[]; signersOmitted?: number; checkedAt: string | null; /** verified, invalid, none or unknown; absent before contract v1.18. */ provenance?: string; builds?: ProfileBuild[] }>;
  truncated?: boolean;
  /**
   * The evaluator's ImageTrustPolicy results for this workload (contract v1.9).
   * Absent from an older Broker; `null` where not read. `available: false` or
   * `evaluatedAt: null` is unknown, never "nothing would be denied".
   */
  imageTrust?: ImageTrust | null;
}

export interface ImageTrustResult {
  /** "namespace/name" or "cluster/name". */
  policy: string;
  namespace: string;
  /** "<kind>/<name>". */
  workload: string;
  container: string;
  digest: string;
  image: string;
  /** Trusted | WouldDeny | Unknown (a verdict the UI does not know reads as Unknown). */
  verdict: string;
  reason?: string | null;
}

/** `supplyChain.imageTrust` (v1.9). Report-only: never sets posture, status or readiness. */
export interface ImageTrust {
  available: boolean;
  reason?: string | null;
  evaluatedAt: string | null;
  total: number;
  wouldDeny: number;
  unknown: number;
  trusted: number;
  policies: string[];
  /** WouldDeny first, at most 20; the counts cover all. */
  results: ImageTrustResult[];
  truncated: boolean;
}

/** Distinct vulnerabilities by their worst tier in this workload. */
export interface VulnTierCounts {
  p0: number;
  p1: number;
  p2: number;
  background: number;
  p0Fixable: number;
  p1Fixable: number;
}

export interface ImageVulnTop {
  id: string;
  tier: 'P0' | 'P1';
  severity: string;
  packages: string[];
  kev: boolean | null;
  epss: number | null;
  fixable: boolean;
}

/** One running (container, digest) in `images.vulnerabilities` (v1.13). */
export interface ImageVulnState {
  container: string;
  digest: string;
  /** scanned | os_unsupported | stale | platform_unknown | partial_sbom | unverified_sbom | tag_match | not_scanned. Only `scanned` can support an ok. */
  state: string;
  sources: string[];
  scannedAt: string | null;
  /** null = not scanned: unknown, not zero. */
  counts: VulnTierCounts | null;
  /** Packages no report could look up; null or absent when none says. */
  notCompared?: number | null;
  /** The worst P0/P1 vulnerabilities, at most 5. */
  top: ImageVulnTop[];
}

export interface ProfileVulnerabilities {
  /** complete | partial | not_scanned */
  status: string;
  counts: VulnTierCounts | null;
  images: ImageVulnState[];
}

export interface ImagesDimension extends DimensionEnvelope {
  runningWindowSeconds: number;
  containers: ImageContainer[];
  truncated: boolean;
  /**
   * Tier counts of the running images (contract v1.13). `null` = no source
   * configured, not read in time, or nothing running (the first reason says
   * which); always `null` from an older Broker.
   */
  vulnerabilities: ProfileVulnerabilities | null;
  /**
   * Signature results of the current digests (contract v1.8). `null` means no
   * current digest on a v1.8 Broker; an older Broker always sends `null`.
   */
  supplyChain: SupplyChainDimension | null;
}

export interface ComputeDimension extends DimensionEnvelope {
  containers: Array<{
    pod: string;
    container: string;
    cpuRequestMillis: number | null;
    cpuLimitMillis: number | null;
    memRequestBytes: number | null;
    memLimitBytes: number | null;
    cpuUsageMillis: number | null;
    memWorkingSetBytes: number | null;
    oomKills: number | null;
    throttledRatio: number | null;
    updatedAt: string;
  }>;
  truncated: boolean;
}

/** What the workload's ServiceAccount may do (contract section 2.7a); not in the rollup. */
export interface RbacDimension extends DimensionEnvelope {
  /** null = not reported or unreadable: unknown, never "no permissions". */
  analysis: {
    serviceAccount: string;
    status: PostureStatus;
    boundRoleCount: number;
    clusterWide: boolean;
    findings: Array<{
      id: string;
      severity: FindingSeverity;
      title: string;
      detail: string;
      role: string;
      binding: string;
      clusterWide: boolean;
      /** On a wildcard over resources: ids of the narrower findings it amounts to. */
      includes?: string[];
    }>;
  } | null;
  /** Some grants were too many to store, so were not checked. */
  truncated: boolean;
}

export interface Control {
  control: 'networkPolicy' | 'seccompProfile' | 'imageAdmission';
  /** networkPolicy audit|unknown; seccompProfile enforcing|audit|none; imageAdmission null (v1). */
  state: 'audit' | 'unknown' | 'enforcing' | 'none' | null;
  detail: string;
  inSync: boolean | null;
}

export interface ReadinessItem {
  id: string;
  ok: boolean | null;
  message: string;
}

export interface VersionRef {
  revision: number;
  contentHash: string;
  createdAt: string;
}

export interface WorkloadProfile {
  workload: {
    clusterId: string;
    namespace: string;
    kind: string;
    name: string;
    transient: boolean;
    pods: { live: number; names: string[]; truncated: boolean };
  };
  generatedAt: string;
  contentHash: string;
  version: VersionRef | null;
  snapshotPending: boolean;
  posture: Posture & { reasons: PostureReason[] };
  attention: Finding[];
  findings: Finding[];
  controls: Control[];
  readiness: ReadinessItem[];
  exposure: {
    ingressPeers: number | null;
    ingressExternal: number | null;
    egressPeers: number | null;
    egressExternal: number | null;
  };
  dimensions: {
    network: NetworkDimension;
    syscalls: SyscallsDimension;
    podSecurity: PodSecurityDimension;
    images: ImagesDimension;
    compute: ComputeDimension;
    /** Absent from a broker before contract v1.11. */
    rbac?: RbacDimension;
  };
  /** Absent from a broker without drift (contract v1.4+; notEvaluated v1.7). */
  drift?: ProfileDrift;
  /** Null when the exec guard never covered it; absent before contract v1.16. */
  execGuard?: ProfileExecGuard | null;
  /** Null when the connection guard never covered it; absent before contract v1.20. */
  connectionGuard?: ProfileConnectionGuard | null;
  /** Null when it was never watched for them; absent before contract v1.18. */
  fileChanges?: ProfileFileChanges | null;
  /** Null when none of its containers was compared with known malware. */
  malware?: ProfileMalware | null;
  /** Null when nobody reported how it can be reached; absent before contract v1.21. */
  attackPath?: AttackPath | null;
  /** Observed capability use and its evidence (P2-7); absent from an older broker. */
  capabilities?: ProfileCapabilities;
}

/** A program the image did not ship, refused or reported as it started (contract section 2.11). */
export interface ExecGuardProgram {
  /** Empty when the container was gone before kguardian learned its name. */
  container: string;
  path: string;
  /** writableLayer | memfd | deleted | dev | ownMount */
  origin: string;
  process: string;
  byLoader: boolean;
  /** false: it ran. */
  blocked: boolean;
  /** At least this often. */
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface ProfileExecGuard {
  /** The weakest of its nodes; null when none reported lately. */
  mode: 'block' | 'audit' | 'unavailable' | null;
  programs: ExecGuardProgram[];
  programsTotal: number;
  programsComplete: boolean;
}

/** A connection no guarded policy allows (contract section 2.14). */
export interface GuardedConnection {
  /** Empty when the container was gone before kguardian learned its name. */
  container: string;
  /** Null for packets with a header of their own. */
  address: string | null;
  port: number;
  /** TCP | UDP | SCTP | raw, or a number */
  protocol: string;
  /** Who had the address then; null when kguardian does not know. */
  peer: {
    /** pod | node | service. For a node, `name` is one of the pods on its network. */
    kind: string;
    namespace: string | null;
    workloadKind: string | null;
    name: string;
  } | null;
  process: string;
  /** Refused; otherwise it was let through. */
  blocked: boolean;
  /** At least this often. */
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface ProfileConnectionGuard {
  /** The weakest of its nodes; null when none reported lately. */
  mode: 'block' | 'audit' | 'noPolicy' | 'unavailable' | null;
  connections: GuardedConnection[];
  connectionsTotal: number;
  connectionsComplete: boolean;
}

/** A change a container made to a watched file (contract section 2.12). */
export interface FileChange {
  /** Empty when the container was gone before kguardian learned its name. */
  container: string;
  path: string;
  /** write | create | replace | delete | rename | permissions | link */
  change: string;
  /** programs | logins | trust | startup | other */
  kind: string;
  process: string;
  /** At least this often. */
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface ProfileFileChanges {
  /** The weakest of its nodes; null when none reported lately. */
  mode: 'on' | 'writesOnly' | 'unavailable' | null;
  changes: FileChange[];
  changesTotal: number;
  changesComplete: boolean;
}

/** Files of its running containers that match known malware (contract 2.13). */
export interface ProfileMalware {
  found: {
    container: string;
    path: string;
    /** ClamAV's name for it. */
    name: string;
    /** It changed after the container started; else the image was built with it. */
    added: boolean;
    pod: string;
    pods: number;
  }[];
  more: number;
  /** Why an empty `found` does not mean that there is none. */
  gap?: string;
  /** Never looked at. */
  volumes: string[];
  signatures: string;
  signaturesMade: string;
  checkedAt: string;
}

/** A drift check that could not run for a container (null = the workload), and why. */
export interface DriftNotEvaluated {
  type: string;
  container: string | null;
  reason: string;
}

/** One file an `unshippedExecutable` item lists (contract v1.7). */
export interface UnshippedFile {
  path: string;
  kind: 'exec' | 'lib' | string;
  /** writableLayer | memfd | deleted (the runtime inventory's unshipped origins). */
  origin: string;
  digest: string;
  /** false: the kernel path walk was cut and `path` is a suffix. */
  pathComplete: boolean;
  firstSeen: string;
  lastSeen: string;
}

/** A drift item's detail, by type (contract section 2.8). Unknown types keep whatever the Broker sent. */
export interface DriftDetail {
  // tagMoved
  imageRef?: string;
  digests?: string[];
  since?: string;
  // imageChangedSinceExport
  containerInExport?: boolean;
  exportedDigests?: string[];
  newDigests?: string[];
  // securityContextRegression
  newlyFailing?: string[];
  levelFrom?: string | null;
  levelTo?: string | null;
  // unshippedExecutable
  origins?: string[];
  files?: UnshippedFile[];
  filesTotal?: number;
  truncated?: boolean;
}

export interface DriftItem {
  type: string;
  findingId: string;
  severity: FindingSeverity;
  container: string | null;
  detail?: DriftDetail;
}

export interface ProfileDrift {
  /** Checks that ran for the whole workload. One not listed was not evaluated. Absent = none. */
  evaluated?: string[];
  notEvaluated?: DriftNotEvaluated[];
  items: DriftItem[];
}

/** One capability's checks (contract section 2.9). */
export interface CapabilityUse {
  capability: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface CapabilityRecommendation {
  drop: string[];
  /** Every used and every probed capability, except the probed-only ones in `probedOmitted`. */
  add: string[];
  /** The part of `add` there only because of probes: remove only after a person confirms. */
  probedKept: string[];
  probedOmitted: { capability: string; reason: string }[];
  /** Settings `add` depends on (allowPrivilegeEscalation: false when anything was omitted). */
  requires?: { allowPrivilegeEscalation?: boolean } | null;
}

export interface ContainerCapabilities {
  container: string;
  digests: string[];
  used: CapabilityUse[];
  denied: CapabilityUse[];
  probed: CapabilityUse[];
  /** sufficient: every current digest watched for the whole window. */
  evidence: 'sufficient' | 'insufficient' | string;
  reason: string | null;
  observedSince: string | null;
  /** null without sufficient evidence. */
  recommendation: CapabilityRecommendation | null;
  /** Capabilities added today that were never used or probed (only with sufficient evidence). */
  unusedAdded: string[];
}

/** Contract v1.6+ (P2-7): not a dimension, never sets posture. */
export interface ProfileCapabilities {
  windowHours: number;
  containers: ContainerCapabilities[];
}

export interface VersionListItem extends VersionRef {
  dimensionHashes: Record<string, string>;
  /** null = unknown: the predecessor was trimmed by retention (contract v1.1). */
  changedDimensions: DimensionName[] | null;
  posture: Pick<Posture, 'status' | 'coverage'>;
}

export interface VersionList {
  namespace: string;
  kind: string;
  name: string;
  items: VersionListItem[];
  nextBefore: number | null;
}

export interface Change<T = unknown> {
  from: T;
  to: T;
}

export interface NetworkRule {
  direction: string;
  protocol: string;
  port: number | null;
  peer: string;
}

export interface CrRef {
  name: string;
  defaultAction: string;
  hash: string;
}

export interface ProfileDiff {
  namespace: string;
  kind: string;
  name: string;
  from: VersionRef | null;
  /** `from` was omitted and the predecessor of `to` was trimmed by
   *  retention, so everything in `to` shows as added. */
  fromTrimmed?: boolean;
  to: VersionRef;
  changed: boolean;
  dimensions: {
    podSecurity: {
      changed: boolean;
      level: Change<PssLevel | null> | null;
      pod: Array<{ field: string } & Change>;
      containersAdded: string[];
      containersRemoved: string[];
      containers: Array<{ name: string; fields: Array<{ field: string } & Change> }>;
    };
    images: {
      changed: boolean;
      containersAdded: string[];
      containersRemoved: string[];
      containers: Array<{ name: string; added: string[]; removed: string[] }>;
    };
    syscalls: {
      changed: boolean;
      added: string[];
      removed: string[];
      captureLevel: Change<string | null> | null;
      cr: Change<CrRef | null> | null;
    };
    network: {
      changed: boolean;
      added: NetworkRule[];
      removed: NetworkRule[];
    };
  };
}
