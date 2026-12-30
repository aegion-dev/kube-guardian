import type { RequestState, ResourceItem } from '../types/resources';

const MI = 1024 * 1024;
const memory = (bytes: number) => (bytes % MI === 0 ? `${bytes / MI}Mi` : String(bytes));

/** CPU and memory in the container's `resources`, as suggested. Limits are kept, raised where they are too low; none is added. */
export function resourcesYaml(i: ResourceItem): string | null {
  const cpu = i.cpu.suggestedRequest;
  const mem = i.memory.suggestedRequest;
  if (cpu === null || mem === null) return null;
  const limits = [
    ...(i.cpu.limit === null ? [] : [`    cpu: ${Math.max(i.cpu.limit, cpu)}m`]),
    ...(i.suggestedMemoryLimit === null ? [] : [`    memory: ${memory(i.suggestedMemoryLimit)}`]),
  ];
  return [
    'resources:',
    '  requests:',
    `    cpu: ${cpu}m`,
    `    memory: ${memory(mem)}`,
    ...(limits.length > 0 ? ['  limits:', ...limits] : []),
    '',
  ].join('\n');
}

export type ResourceFilter = 'low' | 'unset' | 'high' | 'unknown' | 'all';

export const hasState = (i: ResourceItem, s: RequestState) => i.cpu.state === s || i.memory.state === s;

/** What can hurt first: killed, too low, not set; then the largest of what is too high. */
export function sortResources(items: ResourceItem[]): ResourceItem[] {
  const low = (i: ResourceItem) => hasState(i, 'low') || hasState(i, 'throttled');
  const rank = (i: ResourceItem) => (i.oomKills > 0 && i.memory.state === 'low' ? 0 : low(i) ? 1 : hasState(i, 'unset') ? 2 : hasState(i, 'high') ? 3 : hasState(i, 'ok') ? 4 : 5);
  // One core weighs as much as 4 GiB, as on common machines.
  const over = (i: ResourceItem) =>
    i.pods * ((i.cpu.state === 'high' ? (i.cpu.request ?? 0) - (i.cpu.suggestedRequest ?? 0) : 0) / 1000
      + (i.memory.state === 'high' ? (i.memory.request ?? 0) - (i.memory.suggestedRequest ?? 0) : 0) / (4096 * MI));
  return [...items].sort((a, b) => rank(a) - rank(b) || over(b) - over(a) || `${a.namespace}/${a.name}/${a.container}`.localeCompare(`${b.namespace}/${b.name}/${b.container}`));
}
