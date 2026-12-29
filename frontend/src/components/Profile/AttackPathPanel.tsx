import type { ReactNode } from 'react';
import { Route } from 'lucide-react';
import type { AttackPath } from '../../types/attackPath';
import { exploitableText, GAIN_LABEL } from '../../utils/attackPath';
import { routeHref, workloadParams } from '../../utils/routes';
import type { ProfileTab } from '../../utils/profileView';
import { Panel } from './parts';

const HEADLINE: Record<AttackPath['state'], string> = {
  path: 'An attacker from outside could get in here and gain something.',
  through: 'An attacker from outside could get here through another workload and gain something.',
  exposed: 'It can be reached and has a vulnerability that is likely to be exploited. Nothing was found to gain beyond the workload itself.',
  none: 'The steps do not come together.',
  unknown: 'kguardian cannot tell.',
};

const WAY = { public: 'From an internet address', private: 'From a private address outside the cluster', unknown: 'From outside the cluster' } as const;

function Step({ n, title, tab, onOpenTab, children }: { n: number; title: string; tab: ProfileTab; onOpenTab: (t: ProfileTab) => void; children: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="mt-px flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-hubble-border text-[11px] text-tertiary" aria-hidden>{n}</span>
      <div className="min-w-0">
        <button type="button" onClick={() => onOpenTab(tab)} className="font-medium text-primary hover:underline">{title}</button>
        <div className="text-secondary [overflow-wrap:anywhere]">{children}</div>
      </div>
    </li>
  );
}

/** The three steps of an attack from outside (contract section 2.15). Null when nobody reported how it can be reached. */
export function AttackPathPanel({ path, onOpenTab }: { path: AttackPath | null | undefined; onOpenTab: (t: ProfileTab) => void }) {
  if (!path) return null;
  const { state, scope, gains, notJudged, reason, doubts, through = [], throughTotal = 0, throughGap = '' } = path;
  // When another step is known to be missing, who connects to it makes no path.
  const others = state !== 'none';
  return (
    <Panel icon={Route} title="Attack path" hint="Whether someone outside could get in, and what they would gain">
      <div className="space-y-3 px-4 py-3 text-xs">
        <p className={state === 'path' || state === 'through' ? 'font-medium text-severity-high' : 'text-secondary'} data-testid="attack-path-state">
          {HEADLINE[state]}
          {state === 'unknown' && reason && ` Why: ${reason}.`}
        </p>
        <ol className="space-y-2.5">
          <Step n={1} title="A way in" tab="network" onOpenTab={onOpenTab}>
            {scope ? WAY[scope] : through.length > 0 && others ? 'None of its own is known' : 'None is known'}
            {others && through.length > 0 && (
              <>
                <p>Can be got into from outside, and {through.length === 1 ? 'connects' : 'connect'} to it:</p>
                <ul>
                  {through.map((v, i) => (
                    <li key={i}>
                      {v.namespace && v.kind && v.name ? (
                        <>
                          <a href={routeHref('workload', workloadParams(v.namespace, v.kind, v.name))} className="text-primary hover:underline">{v.namespace}/{v.name}</a>
                          <span className="text-tertiary"> on {v.ports.join(', ')}. {WAY[v.scope]}.</span>
                        </>
                      ) : (
                        <>A workload in another namespace<span className="text-tertiary">. {WAY[v.scope]}.</span></>
                      )}
                    </li>
                  ))}
                  {throughTotal > through.length && <li className="text-tertiary">and {throughTotal - through.length} more</li>}
                </ul>
              </>
            )}
            {others && throughGap && <p className="text-tertiary">There may be a way in through another workload: {throughGap}.</p>}
          </Step>
          <Step n={2} title="A vulnerability to use" tab="images" onOpenTab={onOpenTab}>{exploitableText(path)}</Step>
          <Step n={3} title="Something to gain" tab={gains[0]?.kind === 'permissions' ? 'rbac' : 'podSecurity'} onOpenTab={onOpenTab}>
            {gains.length === 0 ? 'Nothing was found' : (
              <ul>
                {gains.map((g) => <li key={g.findingId}>{g.title}</li>)}
              </ul>
            )}
            {notJudged.length > 0 && <p className="text-tertiary">Not fully checked: {notJudged.map((k) => GAIN_LABEL[k]).join(', ')}.</p>}
          </Step>
        </ol>
        {doubts.map((d) => <p key={d} className="text-secondary first-letter:uppercase [overflow-wrap:anywhere]">{d}.</p>)}
        {(state === 'path' || state === 'through' || state === 'exposed') && (
          <p className="text-[11px] text-tertiary">Whether the vulnerable code answers on the way in is not known. {state === 'through' && throughTotal > 1
            ? 'Fixing step 2 or 3 breaks the path. A network policy has to stop each of the workloads in step 1.'
            : state === 'through' && !path.noWayIn
              ? 'Fixing step 2 or 3 breaks the path.'
              : `Fixing any one step breaks the path${state === 'through' ? ', and so does a network policy that stops the connection' : ''}.`}</p>
        )}
      </div>
    </Panel>
  );
}
