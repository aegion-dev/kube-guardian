import type { VulnSeverity } from './vulns';

/** One image scan a pipeline posted (`GET /ci/scans`). */
export interface CiScan {
  id: number;
  receivedAt: string;
  image: string;
  repository: string;
  digest: string | null;
  platform: string | null;
  distro: string | null;
  distroEol: boolean;
  /** Operating system packages were not checked. */
  distroUnknown: boolean;
  scanner: string;
  scannerVersion: string | null;
  databaseBuilt: string | null;
  /** Matches hidden by the scanner's ignore rules. */
  ignored: number;
  /** Findings left out because nothing fixes them. */
  notFixed: number;
  failOn: string | null;
  /** As the pipeline reported it; null: it had no gate. */
  gate: 'pass' | 'fail' | 'unknown' | null;
  runUrl: string | null;
  runRef: string | null;
  runCommit: string | null;
  critical: number;
  high: number;
  medium: number;
  low: number;
  none: number;
  unknown: number;
  kev: number;
  /** Workload containers running the digest now; null: the scan has no digest. */
  runningContainers: number | null;
}

export interface CiScanPage {
  /** False: the Broker has no `ci` token, so nothing can be recorded. */
  enabled: boolean;
  items: CiScan[];
  nextBefore: number | null;
}

export interface CiScanFinding {
  id: string;
  aliases: string[];
  severity: VulnSeverity;
  score: number | null;
  kev: boolean;
  epss: number | null;
  package: string;
  version: string | null;
  type: string | null;
  fixedVersions: string[];
  url: string | null;
}

export interface CiScanDetail extends CiScan {
  findings: CiScanFinding[];
  findingsOmitted: number;
}
