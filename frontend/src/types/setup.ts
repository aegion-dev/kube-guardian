/** `GET /setup` (broker/src/setup.rs). */

export type PartState = 'ok' | 'problem' | 'waiting' | 'off' | 'unknown';

export interface SetupPart {
  id: string;
  title: string;
  state: PartState;
  detail: string;
  lastAt: string | null;
  /** The chart value that turns it on; empty when it is always on. */
  setting: string;
  /** The component whose log says more. */
  logs: string;
}

export interface Setup {
  asOf: string;
  parts: SetupPart[];
  database: { bytes: number; largestTables: { name: string; bytes: number }[] };
}
