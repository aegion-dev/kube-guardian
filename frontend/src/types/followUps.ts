/** `/follow-ups` and `/workloads/…/follow-ups` (broker/src/follow_ups.rs). */

export interface FollowUp {
  id: number;
  namespace: string;
  kind: string;
  name: string;
  findingId: string;
  title: string;
  severity: string;
  tier: 'P0' | 'P1' | 'P2' | null;
  dimension: string;
  /** Empty: nobody. */
  owner: string;
  /** A day, such as 2027-01-10. */
  due: string | null;
  /** Empty: none. */
  ticketUrl: string;
  /** Since when the profile does not have the finding. */
  goneSince: string | null;
  /** Its check ran and did not find it; otherwise nobody could look. */
  goneChecked: boolean;
  /** When a person marked it as done. */
  doneAt: string | null;
  createdAt: string;
  updatedAt: string;
  comments: number;
  /** None of its pods ran in the last week. */
  workloadGone: boolean;
}

export interface FollowUpEntry {
  id: number;
  at: string;
  author: string;
  kind: 'comment' | 'change';
  body: string;
}

/** What is left out stays as it is; an empty text takes it away. */
export interface FollowUpWanted {
  findingId: string;
  owner?: string;
  due?: string;
  ticketUrl?: string;
  done?: boolean;
}
