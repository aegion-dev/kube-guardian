/** A role as the chart's values and the UI's server take it. */
export interface RoleRule {
  name: string;
  groups?: string[];
  users?: string[];
  everyone?: boolean;
  /** Ids, or `*` for all. Left out: the one the UI runs in. */
  clusters?: string[];
  /** Left out: all. */
  namespaces?: string[] | null;
  assistant?: boolean;
  accessLog?: boolean;
  apiKeys?: boolean;
  followUps?: boolean;
  /** Only in the chart's values. */
  editRoles?: boolean;
}

export interface MadeRole {
  id: number;
  name: string;
  /** null: it was removed. */
  role: RoleRule | null;
  changedBy: string;
  changedAt: string;
  /** Why it gives nobody anything. */
  problem?: string;
}

export interface RoleList {
  fixed: RoleRule[];
  items: MadeRole[];
  history: MadeRole[];
  /** Rights that are set up here. */
  can: { accessLog: boolean; apiKeys: boolean; followUps: boolean };
  problem?: string;
}
