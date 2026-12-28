/**
 * Which cluster this page shows: `?cluster=<id>` in front of the `#`, so every
 * link and reload keeps it. Without it, the cluster the UI runs in. It is fixed
 * for the life of the page. Switching loads the page again, and nothing of one
 * cluster can be left standing under the name of another.
 */
export const LOCAL_CLUSTER = 'primary';

export function clusterFromSearch(search: string): string {
  return new URLSearchParams(search).get('cluster') || LOCAL_CLUSTER;
}

/** Where a cluster's Broker answers. An id that is not one gets a 404 there. */
export function apiBaseOf(id: string): string {
  return id === LOCAL_CLUSTER ? '/api' : `/clusters/${encodeURIComponent(id)}/api`;
}

export function clusterHref(id: string, hash = ''): string {
  return `${id === LOCAL_CLUSTER ? window.location.pathname : `?cluster=${encodeURIComponent(id)}`}${hash}`;
}

export const ACTIVE_CLUSTER = typeof window === 'undefined' ? LOCAL_CLUSTER : clusterFromSearch(window.location.search);
