export interface NodeVulnCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  /** Known to be used in attacks. */
  kev: number;
  /** P0 or P1 by the rule for images. null: stored before these were counted. */
  urgent: number | null;
}

/** One node of `GET /node/packages`. */
export interface NodePackages {
  name: string;
  os: { id: string; version: string; name: string };
  kernel: string;
  /** Installed but not running, so its fixes do not apply yet. */
  newerKernel?: string | null;
  /** False: there may be packages that are not listed; `reason` says why. */
  complete: boolean;
  reason: string;
  updatedAt: string;
  stale: boolean;
  packages: number;
  /** Packages without an exact name in the advisories. */
  notCompared: number;
  /** null until the packages were compared: unknown, not zero. */
  counts: NodeVulnCounts | null;
  matchedAt: string | null;
  dbBuilt: string | null;
}

export interface NodeFinding {
  id: string;
  package: string;
  version: string;
  /** Empty: no fix is known. */
  fixedVersion: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  kev: boolean;
  epss: number | null;
  url: string;
  urgent: boolean;
}

/** `GET /node/packages/{node}`. */
export interface NodePackageDetail extends NodePackages {
  findings: NodeFinding[];
  totalFindings: number;
  notComparedPackages: string[];
}
