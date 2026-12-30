import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { ExternalLink, MessageSquare } from 'lucide-react';
import type { FollowUp, FollowUpEntry, FollowUpWanted } from '../../types/followUps';
import type { FollowUpsApi, WorkloadRef } from '../../services/followUpsApi';
import { bareId, dueOf, fateOf, safeLink, ticketName } from '../../utils/followUps';
import { formatAgo, formatTimestamp } from '../../utils/posture';
import { Button } from '../ui/Button';

const CONTROL = 'w-full rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1.5 text-xs text-primary placeholder:text-tertiary';
const LABEL = 'flex flex-col gap-1 text-[11px] text-tertiary min-w-0';
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Owner, due date, ticket and comments in one line, and what became of it. */
export function FollowUpSummary({ f, fate = false }: { f: FollowUp; fate?: boolean }) {
  const due = dueOf(f);
  const link = safeLink(f.ticketUrl);
  return (
    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-secondary min-w-0">
      {f.owner && <span className="[overflow-wrap:anywhere]">Owner: {f.owner}</span>}
      {due && <span className={due.late ? 'text-severity-critical font-medium' : due.soon ? 'text-severity-medium' : ''}>{due.text}</span>}
      {link && (
        <a href={link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 underline hover:text-primary [overflow-wrap:anywhere]">
          {ticketName(f.ticketUrl)}<ExternalLink className="w-3 h-3 shrink-0" aria-label="(opens in a new tab)" />
        </a>
      )}
      {fate && fateOf(f) && <span>{fateOf(f)}</span>}
      {f.comments > 0 && (
        <span className="inline-flex items-center gap-1"><MessageSquare className="w-3 h-3" aria-hidden />{f.comments} comment{f.comments === 1 ? '' : 's'}</span>
      )}
    </span>
  );
}

interface Props {
  workload: WorkloadRef;
  finding: { id: string; title: string };
  followUp?: FollowUp;
  /** The person's role lets them set an owner and comment here. */
  mayWrite: boolean;
  /** A ticket can be created for it. */
  tickets?: boolean;
  api: FollowUpsApi;
  onChange: (f: FollowUp) => void;
}

/** Below a finding: who sees to it, and on demand the form and what was said. */
export function FollowUpLine({ workload, finding, followUp, mayWrite, tickets, api, onChange }: Props) {
  const [open, setOpen] = useState(false);
  const id = useId();
  if (!followUp && !mayWrite) return null;
  return (
    <div className="px-4 pb-3 -mt-1">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {followUp && <FollowUpSummary f={followUp} fate />}
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          aria-label={`${followUp ? 'Details' : 'Follow up'}: ${finding.title}`}
          onClick={() => setOpen((v) => !v)}
          className="text-[11px] text-tertiary underline hover:text-primary"
        >
          {open ? 'Close' : followUp ? 'Details' : 'Follow up'}
        </button>
      </div>
      <div id={id}>
        {open && <FollowUpDetails workload={workload} findingId={bareId(finding.id)} followUp={followUp} mayWrite={mayWrite} tickets={tickets} api={api} onChange={onChange} />}
      </div>
    </div>
  );
}

/** The form, what was said and what was changed. */
export function FollowUpDetails({ workload, findingId, followUp, mayWrite, tickets, api, onChange }: Omit<Props, 'finding'> & { findingId: string }) {
  const [entries, setEntries] = useState<FollowUpEntry[] | null>(null);
  // Only what this person typed; the rest follows what others save.
  const [typed, setTyped] = useState<{ owner?: string; due?: string; ticketUrl?: string }>({});
  const saved = { owner: followUp?.owner ?? '', due: followUp?.due ?? '', ticketUrl: followUp?.ticketUrl ?? '' };
  const { owner, due, ticketUrl } = { ...saved, ...typed };
  const type = (field: keyof typeof saved, value: string) => setTyped((t) => {
    const next = { ...t, [field]: value };
    if (value === saved[field]) delete next[field];
    return next;
  });
  const [text, setText] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const { ns, kind, name } = workload;
  const seq = useRef(0);
  const updated = followUp?.updatedAt;

  useEffect(() => {
    const mine = ++seq.current;
    if (!updated) return;
    api.entries({ ns, kind, name }, findingId)
      .then((e) => { if (mine === seq.current) setEntries(e); })
      .catch((e: unknown) => { if (mine === seq.current) setError(message(e)); });
    return () => { seq.current += 1; };
  }, [api, ns, kind, name, findingId, updated]);

  const save = async (what: () => Promise<FollowUp>, done?: () => void) => {
    setBusy(true);
    setError('');
    try {
      onChange(await what());
      done?.();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };
  const changes: Omit<FollowUpWanted, 'findingId'> = {
    ...(owner.trim() !== saved.owner && { owner: owner.trim() }),
    ...(due !== saved.due && { due }),
    ...(ticketUrl.trim() !== saved.ticketUrl && { ticketUrl: ticketUrl.trim() }),
  };
  const set = (e: FormEvent) => {
    e.preventDefault();
    void save(() => api.set({ ns, kind, name }, { findingId, ...changes }), () => setTyped({}));
  };
  const say = (e: FormEvent) => {
    e.preventDefault();
    void save(() => api.comment({ ns, kind, name }, findingId, text), () => setText(''));
  };

  return (
    <div className="mt-2 space-y-3 rounded-control border border-hubble-border bg-hubble-dark/40 p-3">
      {mayWrite && (
        <form onSubmit={set} className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_10rem_minmax(0,1fr)_auto] sm:items-end">
          <label className={LABEL}>Owner
            <input value={owner} maxLength={100} readOnly={busy} onChange={(e) => type('owner', e.target.value)} placeholder="a person or a team" className={CONTROL} />
          </label>
          <label className={LABEL}>Due
            <input type="date" value={due} min="2020-01-01" max="2100-12-31" readOnly={busy} onChange={(e) => type('due', e.target.value)} className={CONTROL} />
          </label>
          <label className={LABEL}>Link to a ticket
            <input type="url" value={ticketUrl} maxLength={1000} pattern="https?://.+" title="Starts with https://" readOnly={busy} onChange={(e) => type('ticketUrl', e.target.value)} placeholder="https://" className={CONTROL} />
          </label>
          <Button type="submit" size="sm" variant="primary" disabled={busy || Object.keys(changes).length === 0}>Save</Button>
        </form>
      )}
      {error && <p role="alert" className="text-xs text-severity-critical">{error}</p>}
      {entries && entries.length > 0 && (
        <ol aria-label="Comments and changes" className="space-y-2">
          {entries.map((e) => (
            <li key={e.id} className="text-xs">
              <p className="text-[11px] text-tertiary">
                <span className={e.kind === 'comment' ? 'text-secondary' : ''}>{e.author || 'Someone without a name'}</span>{' '}
                <time dateTime={e.at} title={formatTimestamp(e.at)}>{formatAgo(e.at)}</time>
              </p>
              <p className={`whitespace-pre-wrap [overflow-wrap:anywhere] ${e.kind === 'comment' ? 'text-primary' : 'text-tertiary'}`}>{e.body}</p>
            </li>
          ))}
        </ol>
      )}
      {mayWrite && (
        <form onSubmit={say} className="space-y-2">
          <label className={LABEL}>Comment
            <textarea value={text} maxLength={4000} rows={2} readOnly={busy} onChange={(e) => setText(e.target.value)} className={CONTROL} />
          </label>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" disabled={busy || !text.trim()}>Add comment</Button>
            {tickets && !followUp?.ticketUrl && (
              <Button size="sm" disabled={busy} onClick={() => void save(() => api.ticket({ ns, kind, name }, findingId), () => setTyped((t) => { const next = { ...t }; delete next.ticketUrl; return next; }))}>Create Jira ticket</Button>
            )}
            {followUp && (
              <Button size="sm" disabled={busy} onClick={() => void save(() => api.set({ ns, kind, name }, { findingId, done: !followUp.doneAt }))}>
                {followUp.doneAt ? 'Open again' : 'Mark as done'}
              </Button>
            )}
          </div>
        </form>
      )}
    </div>
  );
}
