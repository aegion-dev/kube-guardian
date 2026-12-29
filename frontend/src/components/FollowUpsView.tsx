import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ListTodo } from 'lucide-react';
import type { FollowUp } from '../types/followUps';
import { followUpsApi, NoFollowUps, type FollowUpsApi } from '../services/followUpsApi';
import { dueOf, fateOf, isClosed } from '../utils/followUps';
import { TIER_BADGE_CLASS } from '../utils/severity';
import { FollowUpDetails, FollowUpSummary } from './Profile/FollowUpLine';
import { SectionError, SectionSkeleton } from './Profile/parts';
import { EmptyState } from './ui/EmptyState';

const TH = 'px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-tertiary whitespace-nowrap';
const TD = 'px-4 py-2.5 align-top text-xs text-secondary';
const CONTROL = 'rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1.5 text-xs text-primary';
type Show = 'open' | 'late' | 'closed' | 'all';

interface Props {
  refreshTick?: number;
  /** Only this one; all of them without. */
  namespace?: string;
  onOpenWorkload: (ns: string, kind: string, name: string) => void;
  /** Whether this person may write about workloads of a namespace. */
  mayWrite?: (ns: string) => boolean;
  api?: FollowUpsApi;
}

/** Every finding someone sees to or commented on, the most urgent first. */
export function FollowUpsView({ refreshTick, namespace, onOpenWorkload, mayWrite = () => false, api = followUpsApi }: Props) {
  const [data, setData] = useState<{ items: FollowUp[]; truncated: boolean; tickets?: boolean; of?: string } | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [show, setShow] = useState<Show>('open');
  const [owner, setOwner] = useState('');
  const [open, setOpen] = useState<number | null>(null);
  const seq = useRef(0);
  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const r = await api.all(namespace);
      if (id !== seq.current) return;
      setData({ ...r, of: namespace });
      setError(null);
    } catch (e) {
      if (id === seq.current) setError(e instanceof Error ? e : new Error(String(e)));
    }
  }, [api, namespace]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and Refresh
    void load();
    return () => { seq.current += 1; };
  }, [load, refreshTick]);

  const here = data && data.of === namespace ? data : null;
  const owners = [...new Set(here?.items.map((f) => f.owner).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const items = here?.items.filter((f) =>
    // The one that is open stays, or what is typed there would be lost.
    f.id === open || ((!owner || f.owner === owner)
    && (show === 'all' || (show === 'closed' ? isClosed(f) : show === 'late' ? dueOf(f)?.late : !isClosed(f)))));
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-6 space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="max-w-2xl">
            <h2 className="text-base font-semibold text-primary">Follow-ups</h2>
            <p className="text-xs text-tertiary mt-0.5">
              Findings with an owner, a due date, a ticket or a comment. Set them on a workload's page, below the finding. They change no tier, report or alert.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <select aria-label="Show" value={show} onChange={(e) => setShow(e.target.value as Show)} className={CONTROL}>
              <option value="open">Open</option>
              <option value="late">Overdue</option>
              <option value="closed">Closed</option>
              <option value="all">All</option>
            </select>
            <select aria-label="Owner" value={owner} onChange={(e) => setOwner(e.target.value)} className={`${CONTROL} max-w-48`}>
              <option value="">Every owner</option>
              {(owner && !owners.includes(owner) ? [owner, ...owners] : owners).map((o) => <option key={o} value={o}>{o}</option>)}
            </select>
          </div>
        </div>
        {error instanceof NoFollowUps ? <EmptyState icon={ListTodo} title="Not available" description={error.message} />
          : error ? <SectionError message={error.message} onRetry={() => void load()} />
          : !here && <SectionSkeleton rows={4} />}
        {here?.truncated && <p role="status" className="text-xs text-severity-medium">Only the first 1000 are shown. Choose a namespace to see the rest.</p>}
        {items?.length === 0 && (
          here!.items.length === 0
            ? <EmptyState icon={ListTodo} title="No follow-ups yet" description="Open a workload and choose “Follow up” below a finding." />
            : <EmptyState icon={ListTodo} title="None of these" description="Other follow-ups are hidden by the filters." />
        )}
        {items && items.length > 0 && (
          <div className="relative overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
            <table className="w-full" aria-label="Follow-ups">
              <thead className="border-b border-hubble-border">
                <tr><th className={TH}>Finding</th><th className={TH}>Workload</th><th className={TH}>Follow-up</th></tr>
              </thead>
              <tbody className="divide-y divide-hubble-border">
                {items.map((f) => (
                  <Fragment key={f.id}>
                  <tr>
                    <td className={`${TD} min-w-[14rem]`}>
                      <span className="flex items-start gap-2">
                        {f.tier && <span className={`shrink-0 rounded-md border px-1.5 py-px text-[11px] font-mono font-semibold ${TIER_BADGE_CLASS[f.tier]}`}>{f.tier}</span>}
                        <span className={isClosed(f) ? 'text-tertiary' : 'text-primary'}>{f.title}</span>
                      </span>
                      {fateOf(f) && <span className="block mt-0.5 text-[11px] text-tertiary">{fateOf(f)}</span>}
                    </td>
                    <td className={`${TD} min-w-[10rem]`}>
                      <button type="button" onClick={() => onOpenWorkload(f.namespace, f.kind, f.name)} className="text-left text-primary hover:underline [overflow-wrap:anywhere]">{f.name}</button>
                      <span className="block text-[11px] text-tertiary">{f.namespace} · {f.kind}</span>
                    </td>
                    <td className={`${TD} min-w-[12rem]`}>
                      <FollowUpSummary f={f} />{' '}
                      <button type="button" aria-expanded={open === f.id} aria-label={`Details: ${f.title}, ${f.name}`} onClick={() => setOpen((o) => (o === f.id ? null : f.id))} className="text-[11px] text-tertiary underline hover:text-primary">
                        {open === f.id ? 'Close' : 'Details'}
                      </button>
                    </td>
                  </tr>
                  {open === f.id && (
                    <tr>
                      <td colSpan={3} className="px-4 pb-3">
                        <FollowUpDetails workload={{ ns: f.namespace, kind: f.kind, name: f.name }} findingId={f.findingId} followUp={f} mayWrite={mayWrite(f.namespace)} tickets={here?.tickets && !isClosed(f)} api={api} onChange={(n) => setData((d) => d && { ...d, items: d.items.map((i) => (i.id === n.id ? n : i)) })} />
                      </td>
                    </tr>
                  )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default FollowUpsView;
