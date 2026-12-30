import { useEffect, useState } from 'react';
import { ChevronRight, Route } from 'lucide-react';
import { vulnApi, vulnErrorKind, vulnErrorMessage, type VulnApi } from '../services/vulnApi';
import type { AttackPath, AttackPaths as Paths } from '../types/attackPath';
import { exploitableText, SCOPE_LABEL, startScope } from '../utils/attackPath';
import { routeHref, workloadParams } from '../utils/routes';
import { formatAgo } from '../utils/posture';
import { asUtc } from '../utils/vulnView';
import { SEVERITY_BADGE_CLASS } from '../utils/severity';
import { Panel, SectionSkeleton } from './Profile/parts';
import { Button } from './ui/Button';

/** Shown before "Show all". */
const SHOWN = 10;

/** What the list does not say about the other workloads. */
function rest({ path, through = 0, exposed, exposedNotJudged, unknown, notReported }: Paths['counts']): string[] {
  const n = (c: number) => `${c} ${path + through > 0 ? 'more ' : ''}workload${c === 1 ? '' : 's'}`;
  const out: string[] = [];
  if (exposed > 0) out.push(`${n(exposed)} can be reached and ${exposed === 1 ? 'has' : 'have'} a vulnerability that is likely to be exploited, but nothing was found to gain beyond the workload itself.`);
  if (exposedNotJudged > 0) out.push(`${n(exposedNotJudged)} can be reached and ${exposedNotJudged === 1 ? 'has' : 'have'} such a vulnerability, but not everything there could be to gain was looked at.`);
  if (unknown + notReported > 0) out.push(`For ${n(unknown + notReported)} kguardian cannot tell.`);
  return out;
}

function Item({ item }: { item: Paths['items'][number] }) {
  const { namespace, kind, name } = item;
  const p: AttackPath = item.attackPath;
  const scope = startScope(p);
  const own = p.state === 'path';
  const via = p.through?.[0];
  const others = (p.throughTotal ?? 0) - 1;
  return (
    <li>
      <a
        href={routeHref('workload', workloadParams(namespace, kind, name))}
        className="flex items-start justify-between gap-3 px-4 py-3 hover:bg-hubble-hover/40 transition-colors"
      >
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium text-primary [overflow-wrap:anywhere]">{namespace}/{name}</span>
            <span className="text-xs text-tertiary">{kind}</span>
            {scope && (
              <span className={`rounded-md border px-1.5 py-px text-[11px] font-medium ${SEVERITY_BADGE_CLASS[own ? (scope === 'public' ? 'critical' : 'high') : scope === 'public' ? 'high' : 'medium']}`}>
                {SCOPE_LABEL[scope]}
              </span>
            )}
          </div>
          {!own && via && (
            <p className="text-xs text-secondary [overflow-wrap:anywhere]">
              Through {via.name ? `${via.namespace}/${via.name}` : 'a workload in another namespace'}{others > 0 && ` and ${others} more`}, which {others > 0 ? 'connect' : 'connects'} to it
            </p>
          )}
          <p className="text-xs text-secondary">{exploitableText(p)}</p>
          <p className="text-xs text-tertiary [overflow-wrap:anywhere]">To gain: {p.gains.map((g) => g.title).join('; ')}</p>
          <p className="text-[11px] text-tertiary">Worked out {formatAgo(asUtc(item.computedAt))}</p>
        </div>
        <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-tertiary" aria-hidden />
      </a>
    </li>
  );
}

/** Workloads an attacker could get into from outside and gain something from, in every namespace. */
export function AttackPaths({ refreshTick = 0, api = vulnApi }: { refreshTick?: number; api?: VulnApi }) {
  const [data, setData] = useState<Paths | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [all, setAll] = useState(false);
  useEffect(() => {
    let current = true;
    api.listAttackPaths().then(
      (d) => {
        if (!current) return;
        setData(d);
        setError(null);
      },
      (e) => {
        if (!current) return;
        setData(null);
        setError(e);
      },
    );
    return () => {
      current = false;
    };
  }, [api, refreshTick]);

  // A Broker from before this feature.
  if (error && vulnErrorKind(error) === 'unsupported') return null;
  const { items, counts } = data ?? { items: [], counts: null };
  const nobodyLooked = counts !== null && counts.path + (counts.through ?? 0) + counts.exposed + counts.exposedNotJudged + counts.none + counts.unknown === 0;
  const notes = counts ? rest(counts) : [];
  const total = counts ? counts.path + (counts.through ?? 0) : 0;
  return (
    <Panel
      icon={Route}
      title="Attack paths"
      hint="In every namespace: reachable from outside or through another workload, likely to be exploited, and something to gain"
      action={
        items.length > SHOWN ? (
          <Button variant="ghost" size="sm" aria-expanded={all} onClick={() => setAll((v) => !v)}>
            {all ? `Show ${SHOWN}` : `Show all ${items.length}`}
          </Button>
        ) : undefined
      }
    >
      {error ? (
        <p role="alert" className="px-4 py-3 text-xs text-hubble-error">Could not read the attack paths: {vulnErrorMessage(error)}</p>
      ) : !data ? (
        <SectionSkeleton rows={2} />
      ) : nobodyLooked ? (
        <p className="px-4 py-3 text-xs text-secondary">
          Not known yet. kguardian needs to know how workloads can be reached from outside, which{' '}
          <span className="font-mono">evaluator.outsideAccess.enabled</span> in the chart turns on. After that it takes a few minutes.
        </p>
      ) : (
        <>
          {items.length > 0 ? (
            <ul className="divide-y divide-hubble-border" aria-label="Attack paths">
              {(all ? items : items.slice(0, SHOWN)).map((i) => <Item key={`${i.namespace}/${i.kind}/${i.name}`} item={i} />)}
            </ul>
          ) : (
            <p className="px-4 pt-3 text-xs text-secondary">No workload was found with all three.</p>
          )}
          <div className="space-y-1 border-t border-hubble-border/50 px-4 py-3 text-[11px] text-tertiary first:border-t-0">
            {total > items.length && <p>{total - items.length} more not listed.</p>}
            {notes.map((n) => <p key={n}>{n}</p>)}
            <p>A path means the three are there together. Whether the vulnerable code answers on the way in is not known.</p>
          </div>
        </>
      )}
    </Panel>
  );
}
