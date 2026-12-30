import { useCallback, useEffect, useRef, useState } from 'react';
import { CircleCheck, CircleDashed, CircleHelp, Clock, HeartPulse, TriangleAlert, type LucideIcon } from 'lucide-react';
import { useAccess } from '../contexts/AccessContext';
import { NoSetup, readSetup } from '../services/setupApi';
import type { PartState, Setup, SetupPart } from '../types/setup';
import { formatAgo, formatTimestamp } from '../utils/posture';
import { sizeOf } from '../utils/setup';
import { EmptyState } from './ui/EmptyState';
import { SectionError, SectionSkeleton } from './Profile/parts';

const STATE: Record<PartState, { word: string; icon: LucideIcon; tone: string }> = {
  problem: { word: 'Problem', icon: TriangleAlert, tone: 'text-severity-critical' },
  unknown: { word: 'Not known', icon: CircleHelp, tone: 'text-severity-medium' },
  waiting: { word: 'Waiting', icon: Clock, tone: 'text-severity-medium' },
  ok: { word: 'Working', icon: CircleCheck, tone: 'text-hubble-success' },
  off: { word: 'Off', icon: CircleDashed, tone: 'text-tertiary' },
};
const ORDER = Object.keys(STATE) as PartState[];

function Row({ p }: { p: SetupPart }) {
  const s = STATE[p.state] ?? STATE.unknown;
  const quiet = p.state === 'ok' || p.state === 'off';
  return (
    <li className="px-4 py-3 flex items-start gap-3">
      <s.icon className={`w-4 h-4 mt-0.5 shrink-0 ${s.tone}`} aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="text-sm text-primary">{p.title} <span className={`text-xs ${s.tone}`}>{s.word}</span></p>
        {p.detail && <p className="text-xs text-secondary mt-0.5">{p.detail}</p>}
        {p.state === 'off' && p.setting && <p className="text-xs text-tertiary mt-0.5">Turn it on with <code className="font-mono [overflow-wrap:anywhere]">{p.setting}</code> in the chart's values.</p>}
        {!quiet && p.setting && p.state !== 'problem' && <p className="text-xs text-tertiary mt-0.5">Setting: <code className="font-mono [overflow-wrap:anywhere]">{p.setting}</code></p>}
        {!quiet && p.logs && <p className="text-xs text-tertiary mt-0.5">Log of: {p.logs}</p>}
      </div>
      {p.lastAt && <time dateTime={p.lastAt} title={formatTimestamp(p.lastAt)} className="shrink-0 text-xs text-tertiary">{formatAgo(p.lastAt)}</time>}
    </li>
  );
}

/** Which parts of kguardian are on, and whether each still delivers. */
export function HealthView({ refreshTick, read = readSetup }: { refreshTick?: number; read?: () => Promise<Setup> }) {
  const access = useAccess();
  const [data, setData] = useState<Setup | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const seq = useRef(0);
  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const r = await read();
      if (id !== seq.current) return;
      setData(r);
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e instanceof Error ? e : new Error(String(e)));
    }
  }, [read]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and Refresh
    void load();
    return () => { seq.current += 1; };
  }, [load, refreshTick]);

  // Only the UI's server knows this one.
  const signIn: SetupPart[] = access.state === 'on' || access.state === 'off' ? [{
    id: 'roles', title: 'Roles in the UI', lastAt: null, logs: 'frontend', setting: 'frontend.roles.enabled',
    state: access.state === 'on' ? 'ok' : 'off',
    detail: access.state === 'on' ? '' : 'Everyone who can open this page sees everything in it.',
  }] : [];
  const parts = data && [...data.parts, ...signIn].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state));
  const bad = parts?.filter((p) => p.state === 'problem').length ?? 0;
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-4xl px-4 sm:px-6 py-6 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-primary">Health</h2>
          <p className="text-xs text-tertiary mt-0.5">
            Which parts of kguardian are on, and when each last delivered. It is about kguardian, not about your workloads.
          </p>
        </div>
        {error instanceof NoSetup ? <EmptyState icon={HeartPulse} title="Not available" description={error.message} />
          : error ? <SectionError message={error.message} onRetry={() => void load()} />
          : !data && <SectionSkeleton rows={6} />}
        {parts && (
          <>
            {error && <p role="status" className="text-xs text-severity-medium">Shown as of {formatTimestamp(data!.asOf)}.</p>}
            <p className="text-sm text-secondary">{bad === 0 ? 'No problem found in what is on.' : bad === 1 ? 'One part needs a look.' : `${bad} parts need a look.`}</p>
            <ul aria-label="Parts" className="divide-y divide-hubble-border rounded-surface border border-hubble-border bg-hubble-card">
              {parts.map((p) => <Row key={p.id} p={p} />)}
            </ul>
            <section aria-label="Database" className="rounded-surface border border-hubble-border bg-hubble-card p-4">
              <h3 className="text-sm font-semibold text-primary">Database: {sizeOf(data!.database.bytes)}</h3>
              <p className="text-xs text-tertiary mt-0.5">The Broker cannot see how much room is left on its disk. The largest tables:</p>
              <dl className="mt-3 grid gap-x-8 gap-y-1 sm:grid-cols-2">
                {data!.database.largestTables.map((t) => (
                  <div key={t.name} className="flex justify-between gap-3 text-xs">
                    <dt className="font-mono text-secondary [overflow-wrap:anywhere]">{t.name}</dt>
                    <dd className="text-primary whitespace-nowrap">{sizeOf(t.bytes)}</dd>
                  </div>
                ))}
              </dl>
            </section>
          </>
        )}
      </div>
    </div>
  );
}

export default HealthView;
