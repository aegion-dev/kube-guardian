import { useCallback, useEffect, useRef, useState } from 'react';
import { ScrollText } from 'lucide-react';
import { vulnApi, vulnErrorMessage, type VulnApi } from '../services/vulnApi';
import type { AccessAction, AccessEntry, AccessLogPage } from '../types/accessLog';
import { outcomeOf, whatOf, whoOf } from '../utils/accessLog';
import { SectionSkeleton } from './Profile/parts';
import { EmptyState } from './ui/EmptyState';
import { VulnErrorState } from './Vulns/parts';

const TH = 'px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-tertiary whitespace-nowrap';
const TD = 'px-4 py-2.5 align-top text-xs text-secondary';
const PAGE = 100;

const ACTIONS: { id: AccessAction | undefined; label: string }[] = [
  { id: undefined, label: 'All' },
  { id: 'view', label: 'Views' },
  { id: 'export', label: 'Exports' },
  { id: 'change', label: 'Changes' },
  { id: 'refused', label: 'Refused' },
];
const DID: Record<AccessAction, string> = { view: 'Viewed', export: 'Exported', change: 'Changed', refused: 'Was refused', lost: 'Not listed' };
const DAYS: { days: number; label: string }[] = [
  { days: 1, label: 'Last 24 hours' },
  { days: 7, label: 'Last 7 days' },
  { days: 30, label: 'Last 30 days' },
  { days: 0, label: 'All of it' },
];

/** The end of an entry: the time, with the day when it is another one. */
function until(e: AccessEntry): string {
  const [a, b] = [new Date(e.firstAt), new Date(e.lastAt)];
  return a.toDateString() === b.toDateString() ? b.toLocaleTimeString() : b.toLocaleString();
}

interface Props {
  refreshTick?: number;
  api?: Pick<VulnApi, 'getAccessLog'>;
}

/** Who looked at, exported or changed what. Only for a role that includes it. */
export function AccessLogView({ refreshTick, api = vulnApi }: Props) {
  const [action, setAction] = useState<AccessAction | undefined>();
  const [days, setDays] = useState(7);
  const [typed, setTyped] = useState('');
  const [user, setUser] = useState('');
  const [data, setData] = useState<AccessLogPage | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [more, setMore] = useState(false);
  const seq = useRef(0);
  // One start for all pages of a list.
  const since = useRef<string | undefined>(undefined);

  const load = useCallback(async (before?: number) => {
    const id = ++seq.current;
    if (before === undefined) since.current = days ? new Date(Date.now() - days * 86_400_000).toISOString() : undefined;
    setMore(before !== undefined);
    try {
      const r = await api.getAccessLog({ since: since.current, action, user: user || undefined, before, limit: PAGE });
      if (id !== seq.current) return;
      setData((was) => (before !== undefined && was ? { ...r, items: [...was.items, ...r.items] } : r));
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e);
    } finally {
      if (id === seq.current) setMore(false);
    }
  }, [api, action, days, user]);
  // What another filter found must not stay up under this one.
  // eslint-disable-next-line react-hooks/set-state-in-effect -- reset on a filter change
  useEffect(() => setData(null), [action, days, user]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount, filter change and Refresh
    void load();
    return () => {
      seq.current += 1;
    };
  }, [load, refreshTick]);

  const control = 'rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1 text-xs text-primary placeholder:text-tertiary';
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-6 space-y-5">
        <div className="max-w-3xl">
          <h2 className="text-base font-semibold text-primary">Access log</h2>
          <p className="text-xs text-tertiary mt-0.5">
            Who read a report, exported something, changed something or was refused in this cluster. Lists that every page loads, such as pods and traffic, are not in it, except when an API key reads them. Names are those the UI's sign-in sent; anyone who holds a Broker token could send another.
            {data?.enabled && ` Entries are kept for ${data.keptDays} days.`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {ACTIONS.map((a) => (
            <button key={a.label} type="button" aria-pressed={action === a.id} onClick={() => setAction(a.id)}
              className={`rounded-control border px-2.5 py-1 text-xs ${action === a.id ? 'border-hubble-accent text-primary' : 'border-hubble-border text-secondary hover:text-primary'}`}>
              {a.label}
            </button>
          ))}
          <select aria-label="Time" value={days} onChange={(e) => setDays(Number(e.target.value))} className={control}>
            {DAYS.map((d) => <option key={d.days} value={d.days}>{d.label}</option>)}
          </select>
          <form className="sm:ml-auto w-full sm:w-64" onSubmit={(e) => { e.preventDefault(); setUser(typed.trim()); }}>
            <input type="search" value={typed} onChange={(e) => { setTyped(e.target.value); if (!e.target.value) setUser(''); }} placeholder="Exact name or email, then Enter" aria-label="Person" className={`${control} w-full`} />
          </form>
        </div>
        {Boolean(error) && data && <p role="alert" className="text-xs text-severity-critical">Could not read it: {vulnErrorMessage(error)}</p>}
        {!data && (error ? <VulnErrorState error={error} unsupportedTitle="Access log not available" authTitle="The access log was refused" onRetry={() => void load()} /> : <SectionSkeleton rows={6} />)}
        {data && !data.enabled && <p role="alert" className="text-xs text-severity-medium">The Broker is not logging (broker.accessLog.enabled is false). What is listed is from before.</p>}
        {data && data.lost > 0 && <p role="alert" className="text-xs text-severity-medium">{data.lost} request{data.lost === 1 ? '' : 's'} in this time {data.lost === 1 ? 'is' : 'are'} not listed, because there were too many at once or the log is full.</p>}
        {data && data.items.length === 0 && <EmptyState icon={ScrollText} title="No entries" description={user ? `Nothing by "${user}" in this time. The name has to be complete, as your sign-in sends it.` : 'Nothing was logged in this time.'} />}
        {data && data.items.length > 0 && (
          <div className="relative overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
            <table className="w-full" aria-label="Access log">
              <thead className="border-b border-hubble-border">
                <tr><th className={TH}>When</th><th className={TH}>Who</th><th className={TH}>What</th></tr>
              </thead>
              <tbody className="divide-y divide-hubble-border">
                {data.items.map((e) => {
                  const outcome = outcomeOf(e);
                  const what = whatOf(e);
                  return (
                    <tr key={e.id}>
                      <td className={`${TD} whitespace-nowrap`}>
                        <time dateTime={e.firstAt}>{new Date(e.firstAt).toLocaleString()}</time>
                        {e.count > 1 && <p className="text-[11px] text-tertiary">{e.count} times until <time dateTime={e.lastAt}>{until(e)}</time></p>}
                      </td>
                      <td className={`${TD} min-w-[11rem]`}>
                        <p className="text-primary [overflow-wrap:anywhere]">{whoOf(e)}</p>
                        <p className="text-[11px] text-tertiary">{e.credential === 'api-key' ? 'API key, ' : e.reportedUser && `${e.credential} token, `}from {e.client || 'an unknown address'}</p>
                      </td>
                      <td className={`${TD} min-w-[16rem]`}>
                        <p>
                          <span className={e.action === 'refused' ? 'text-severity-high' : 'text-primary'}>{DID[e.action]}</span>
                          {what && `${e.action === 'refused' ? ':' : ''} ${what}`}
                          {outcome && <span className="text-tertiary">, {outcome}</span>}
                        </p>
                        {e.target && <p className="font-mono text-[11px] text-tertiary [overflow-wrap:anywhere]">{e.method} {e.target}</p>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {data?.nextBefore != null && (
          <button type="button" disabled={more} onClick={() => void load(data.nextBefore ?? undefined)} className="rounded-control border border-hubble-border px-3 py-1.5 text-xs text-primary hover:border-hubble-accent disabled:opacity-60">
            {more ? 'Loading…' : 'Show older entries'}
          </button>
        )}
      </div>
    </div>
  );
}

export default AccessLogView;
