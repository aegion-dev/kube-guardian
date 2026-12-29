/** `GET /access-log` (broker/src/access_log.rs). */

export type AccessAction = 'view' | 'export' | 'change' | 'refused' | 'lost';

export interface AccessEntry {
  id: number;
  firstAt: string;
  lastAt: string;
  /** The same request within five minutes is one entry. */
  count: number;
  action: AccessAction;
  method: string;
  /** The route, such as `/images/{digest}/sbom`. */
  route: string;
  /** What was asked for on it. */
  target: string;
  status: number;
  /** Which token the request had. */
  credential: string;
  /** Empty for a token without a person. */
  reportedUser: string;
  client: string;
}

export interface AccessLogPage {
  enabled: boolean;
  keptDays: number;
  /** Requests in this time that are not listed, whatever the filters. */
  lost: number;
  items: AccessEntry[];
  /** For the next page, or null on the last. */
  nextBefore: number | null;
}

export interface AccessLogQuery {
  since?: string;
  action?: AccessAction;
  user?: string;
  before?: number;
  limit?: number;
}
