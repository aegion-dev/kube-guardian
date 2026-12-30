/**
 * Which cluster this page shows: `?cluster=<id>` in front of the `#`, so every
 * link and reload keeps it. Without it, the cluster the UI runs in. It is fixed
 * for the life of the page. Switching loads the page again, and nothing of one
 * cluster can be left standing under the name of another.
 */
export const LOCAL_CLUSTER = 'primary';

/** As the server has it (clusters.ts). `..` in a path would lead to the local Broker. */
const CLUSTER_ID = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
export const isClusterId = (id: unknown): id is string => typeof id === 'string' && CLUSTER_ID.test(id);

export function clusterFromSearch(search: string): string {
  return new URLSearchParams(search).get('cluster') || LOCAL_CLUSTER;
}

/** Where a cluster's Broker answers. For an id that is not set up, or is none, that is a 404. */
export function apiBaseOf(id: string): string {
  return id === LOCAL_CLUSTER ? '/api' : `/clusters/${isClusterId(id) ? id : '_'}/api`;
}

export function clusterHref(id: string, hash = ''): string {
  return `${id === LOCAL_CLUSTER ? window.location.pathname : `?cluster=${encodeURIComponent(id)}`}${hash}`;
}

export const ACTIVE_CLUSTER = typeof window === 'undefined' ? LOCAL_CLUSTER : clusterFromSearch(window.location.search);
