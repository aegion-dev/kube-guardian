/** `/api-keys` (broker/src/api_keys.rs). */

export interface ApiKey {
  id: number;
  name: string;
  /** How the key begins. */
  hint: string;
  /** null: all of them. */
  namespaces: string[] | null;
  /** Other clusters it is also for. An older Broker does not say. */
  clusters?: string[] | null;
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  /** Up to a minute behind. */
  lastUsedAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
}

export interface ApiKeyList {
  /** Whether the Broker takes keys at all. */
  enabled: boolean;
  maxDays: number;
  requestsPerMinute: number;
  items: ApiKey[];
}

export interface NewApiKey {
  name: string;
  expiresInDays: number;
  /** Left out: all of them. */
  namespaces?: string[];
  /** Other clusters it is also for. Left out: none. */
  clusters?: string[];
}
