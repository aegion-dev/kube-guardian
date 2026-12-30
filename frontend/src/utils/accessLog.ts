import type { AccessEntry } from '../types/accessLog';

/** By the start of the route, the more specific first. */
const WHAT: [RegExp, string][] = [
  [/^\/access-log/, 'this log'],
  [/^\/api-keys/, 'API keys'],
  [/^\/ui-roles/, 'roles'],
  [/^\/scim\//, 'people and groups'],
  [/^\/compliance/, 'compliance report'],
  [/^\/node\/checks/, 'node checks'],
  [/^\/node\/packages/, 'software of the nodes'],
  [/^\/vulnerabilities/, 'vulnerabilities'],
  [/^\/admission/, 'image warnings'],
  [/^\/images\/.*\/sbom/, 'bill of materials'],
  [/^\/images\/.*\/vulnerabilities/, 'vulnerabilities of an image'],
  [/^\/ci\/scans/, 'CI scans'],
  [/^\/seccomp\/profiles/, 'seccomp profile'],
  [/^\/workloads\/.*\/export/, 'security bundle of a workload'],
  [/^\/workloads\/.*\/follow-ups/, 'follow-up of a finding'],
  [/^\/workloads\/.*\/profile/, 'security profile of a workload'],
];

export const whatOf = (e: AccessEntry): string => WHAT.find(([re]) => re.test(e.route))?.[1] ?? '';

/** Who it was, as far as the Broker knows. */
export function whoOf(e: AccessEntry): string {
  if (e.reportedUser) return e.reportedUser.replace(/^component:/, 'kguardian ');
  // The entry for all that did not get one of their own, whoever they were.
  if (e.action === 'lost' && e.credential === 'none') return 'several callers';
  return e.credential === 'none' ? 'no valid token' : `${e.credential} token`;
}

/** Why a request ended as it did, where that is worth a word. */
export function outcomeOf(e: AccessEntry): string {
  if (e.action === 'lost') return '';
  if (e.status === 401) return 'no valid token';
  if (e.status === 403) return 'not allowed';
  if (e.status === 499) return 'hung up before the answer';
  return e.status >= 400 ? `failed (${e.status})` : '';
}
