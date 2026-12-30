import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import type { ExceptionsApi } from '../services/exceptionsApi';
import type { ComplianceException } from '../types/compliance';
import type { Decision, ExceptionDetail, ExceptionRules, RiskAcceptance } from '../types/exceptions';
import { samePerson, scopeOf, treatmentLabel } from '../utils/exceptions';
import { safeLink } from '../utils/followUps';
import { formatAgo, formatTimestamp } from '../utils/posture';
import { Button } from './ui/Button';

const CONTROL = 'mt-1 block w-full rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1.5 text-xs text-primary placeholder:text-tertiary';
const RANK = { invalid: 0, expired: 1, active: 2 };
const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

export interface ExceptionRights {
  /** Whether this person may ask, comment and withdraw there. null is a node. */
  ask: (namespace: string | null) => boolean;
  approve: (namespace: string | null) => boolean;
  /** Who they are, as the Broker knows them. */
  me?: string;
}

interface PanelProps {
  /** From the report: what the chart sets, and how much each one accepts. */
  reported: ComplianceException[];
  /** null: this Broker keeps none. */
  asked: { items: RiskAcceptance[]; truncated: boolean; rules: ExceptionRules } | null;
  problem?: string | null;
  titles: ReadonlyMap<string, string>;
  rights: ExceptionRights;
  api: ExceptionsApi;
  onChange: () => void;
  /** Counts up with Refresh, so that what is open is read again too. */
  refreshTick?: number;
}

/** Every accepted failure in one place, whoever recorded it, and those that wait for a decision. */
export function ExceptionsPanel({ reported, asked, problem, titles, rights, api, onChange, refreshTick }: PanelProps) {
  const [ended, setEnded] = useState(false);
  // Why a step was refused. The item itself may be in another group by then.
  const [refused, setRefused] = useState('');
  const chart = reported.filter((e) => e.id == null).sort((a, b) => RANK[a.status] - RANK[b.status]);
  const items = asked?.items ?? [];
  const waiting = items.filter((i) => i.state === 'requested');
  const active = items.filter((i) => i.state === 'approved');
  const over = items.filter((i) => i.state !== 'requested' && i.state !== 'approved');
  if (!chart.length && !items.length && !problem) return null;
  const accepts = new Map(reported.map((e) => [e.id, e.accepted]));
  const one = (i: RiskAcceptance) => <Asked key={i.id} item={i} accepts={accepts.get(i.id)} rules={asked!.rules} titles={titles} rights={rights} api={api} refreshTick={refreshTick} onChange={() => { setRefused(''); onChange(); }} onRefused={(why) => { setRefused(`${scopeOf(i)}: ${why}`); onChange(); }} />;
  return (
    <section id="exceptions" aria-label="Exceptions" className="rounded-surface border border-hubble-border bg-hubble-card px-4 py-3 space-y-4">
      <h3 className="text-sm font-medium text-primary">Exceptions</h3>
      {refused && <p role="alert" className="text-xs text-severity-critical">{refused}</p>}
      {problem && <p role="alert" className="text-xs text-severity-critical">{asked ? 'Could not refresh those asked for here' : 'Those asked for here could not be read'}: {problem}</p>}
      {waiting.length > 0 && <Group title="Waiting for a decision">{waiting.map(one)}</Group>}
      {active.length > 0 && <Group title="In force">{active.map(one)}</Group>}
      {chart.length > 0 && (
        <Group title="Set in the chart" about="Under broker.compliance.exceptions. They are changed there.">
          {chart.map((e, i) => <Chart key={i} e={e} titles={titles} />)}
        </Group>
      )}
      {over.length > 0 && (
        <div>
          <Button size="sm" variant="ghost" aria-expanded={ended} onClick={() => setEnded(!ended)}>{ended ? 'Hide' : 'Show'} {over.length} that ended or were declined</Button>
          {ended && <ul className="mt-2 space-y-2 text-xs">{over.map(one)}</ul>}
        </div>
      )}
      {asked?.truncated && <p className="text-xs text-severity-medium">Only the first {items.length} are shown. Pick a namespace to see the rest.</p>}
    </section>
  );
}

function Group({ title, about, children }: { title: string; about?: string; children: React.ReactNode }) {
  return (
    <div>
      <h4 className="text-xs font-medium text-secondary">{title}</h4>
      {about && <p className="text-xs text-tertiary">{about}</p>}
      <ul className="mt-2 space-y-2 text-xs">{children}</ul>
    </div>
  );
}

function Chart({ e, titles }: { e: ComplianceException; titles: ReadonlyMap<string, string> }) {
  if (e.status === 'invalid') return <li className="[overflow-wrap:anywhere]"><span className="text-severity-critical">Not used, {e.problem}.</span></li>;
  return (
    <li className="[overflow-wrap:anywhere]">
      <span className="text-primary">{scopeOf(e)}</span> {e.kind && <span className="text-tertiary">{e.kind}</span>}{' '}
      <span className={e.status === 'expired' ? 'text-severity-critical' : 'text-secondary'}>{e.status === 'expired' ? `Expired ${e.expires}` : `Until ${e.expires}, accepts ${plural(e.accepted, 'failing check')}`}.</span>
      <span className="block text-secondary">{e.treatment && e.treatment !== 'accepted' && `${treatmentLabel(e.treatment)}. `}{e.reason}. Owner: {e.owner}.</span>
      {e.mitigations && <span className="block text-secondary whitespace-pre-wrap">{e.mitigations}</span>}
      <span className="block text-tertiary">{e.checks.map((c) => titles.get(c) ?? c).join(', ')}</span>
    </li>
  );
}

function stateOf(i: RiskAcceptance, accepts?: number): string {
  switch (i.state) {
    case 'requested': return `Asked for by ${i.requestedBy} ${formatAgo(i.requestedAt)}, until ${i.expires}`;
    case 'approved': return `Until ${i.expires}${accepts === undefined ? '' : `, accepts ${plural(accepts, 'failing check')}`}`;
    case 'expired': return i.approvedBy ? `Expired ${i.expires}` : `Nobody decided before its last day, ${i.expires}`;
    default: return `${i.state[0].toUpperCase()}${i.state.slice(1)}${i.endedAt ? ` ${formatAgo(i.endedAt)}` : ''}`;
  }
}

interface StepProps { item: RiskAcceptance; rules: ExceptionRules; rights: ExceptionRights; api: ExceptionsApi; onChange: () => void; onRefused: (why: string) => void; refreshTick?: number }

function Asked({ accepts, titles, ...step }: StepProps & { accepts?: number; titles: ReadonlyMap<string, string> }) {
  const { item: i, rights } = step;
  const [open, setOpen] = useState(false);
  const label = open ? 'Close' : i.state === 'requested' && rights.approve(i.namespace) ? 'Review' : 'Details';
  return (
    <li className="[overflow-wrap:anywhere] border-t border-hubble-border/50 pt-2 first:border-0 first:pt-0">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <span className="text-primary">{scopeOf(i)}</span> {i.kind && <span className="text-tertiary">{i.kind}</span>}{' '}
          <span className="text-secondary">{stateOf(i, accepts)}.</span>
          <span className="block text-secondary">{treatmentLabel(i.treatment)}. {i.reason}</span>
          <span className="block text-tertiary">{i.checks.map((c) => titles.get(c) ?? c).join(', ')}</span>
        </div>
        <Button size="sm" aria-expanded={open} aria-label={`${label}: ${scopeOf(i)}, ${i.checks.map((c) => titles.get(c) ?? c).join(', ')}`} onClick={() => setOpen(!open)}>{label}</Button>
      </div>
      {open && <Details {...step} />}
    </li>
  );
}

function Details({ item: i, rules, rights, api, onChange, onRefused, refreshTick }: StepProps) {
  const [detail, setDetail] = useState<ExceptionDetail | null>(null);
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const seq = useRef(0);
  const load = useCallback(async () => {
    const mine = ++seq.current;
    try {
      const d = await api.one(i.id);
      if (mine === seq.current) setDetail(d);
    } catch (e) {
      if (mine === seq.current) setError(e instanceof Error ? e.message : String(e));
    }
  }, [api, i.id]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch when it opens, and after each step
    void load();
    return () => { seq.current += 1; };
  }, [load, i.state, refreshTick]);

  const run = async (what: () => Promise<unknown>, reload: boolean) => {
    setBusy(true);
    setError('');
    try {
      await what();
      setText('');
      if (reload) onChange();
      else void load();
    } catch (e) {
      const why = e instanceof Error ? e.message : String(e);
      // Someone else may have been first: then what is shown here is old.
      const now = await api.one(i.id).catch(() => null);
      if (now && now.item.state !== i.state) onRefused(why);
      else setError(why);
    } finally {
      setBusy(false);
    }
  };
  const decide = (d: Decision) => void run(() => api.decide(i.id, d, text), true);
  const mine = samePerson(rights.me, i.requestedBy);
  const mayApprove = rights.approve(i.namespace);
  const mayAsk = rights.ask(i.namespace);
  const waiting = i.state === 'requested';
  const mayDecide = mayApprove && (waiting || i.state === 'approved');
  const said = text.trim() !== '';
  const link = safeLink(i.evidenceUrl);
  const covers = detail?.covers;

  return (
    <div className="mt-2 space-y-3 rounded-control border border-hubble-border bg-hubble-dark/40 p-3">
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[9rem_minmax(0,1fr)]">
        <dt className="text-tertiary">Done instead</dt><dd className="whitespace-pre-wrap text-primary">{i.mitigations || 'Nothing was named'}</dd>
        <dt className="text-tertiary">Owner</dt><dd className="text-primary">{i.owner}</dd>
        {i.approvedBy && <><dt className="text-tertiary">Approved by</dt><dd className="text-primary">{i.approvedBy}{i.approvedAt && <span className="text-tertiary" title={formatTimestamp(i.approvedAt)}> {formatAgo(i.approvedAt)}</span>}</dd></>}
        {i.evidenceUrl && <><dt className="text-tertiary">Evidence</dt><dd className="text-primary">{link ? <a href={link} target="_blank" rel="noopener noreferrer" className="text-accent-fg hover:underline">{i.evidenceUrl}</a> : i.evidenceUrl}</dd></>}
        {covers && (waiting || i.state === 'approved') && (
          <><dt className="text-tertiary">Covers now</dt><dd className="text-primary">{covers.failures === 0 ? 'Nothing that fails' : `${plural(covers.failures, 'failing check')} on ${plural(covers.on, i.node ? 'node' : 'workload')}`}{covers.truncated && ', and maybe more: not every workload was read'}</dd></>
        )}
      </dl>
      {detail && detail.entries.length > 0 && (
        <ol aria-label="History" className="space-y-2">
          {detail.entries.map((e) => (
            <li key={e.id}>
              <p className="text-[11px] text-tertiary"><span className={e.kind === 'comment' ? 'text-secondary' : ''}>{e.author}</span> <time dateTime={e.at} title={formatTimestamp(e.at)}>{formatAgo(e.at)}</time></p>
              <p className={`whitespace-pre-wrap ${e.kind === 'comment' ? 'text-primary' : 'text-tertiary'}`}>{e.body}</p>
            </li>
          ))}
        </ol>
      )}
      {(mayAsk || mayDecide) && (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); if (mayAsk) void run(() => api.comment(i.id, text), false); }} className="space-y-2">
          <label className="block text-xs text-secondary">{!mayAsk ? 'Why you decide so' : mayDecide ? 'Comment, or why you decide so' : 'Comment'}
            <textarea value={text} maxLength={4000} rows={2} readOnly={busy} onChange={(e) => setText(e.target.value)} className={CONTROL} />
          </label>
          <div className="flex flex-wrap items-center gap-2">
            {mayApprove && waiting && <Button size="sm" variant="primary" type="button" disabled={busy || (mine && !rules.selfApproval)} onClick={() => decide('approve')}>Approve</Button>}
            {mayApprove && waiting && <Button size="sm" type="button" disabled={busy || !said} title={said ? undefined : 'Write why first'} onClick={() => decide('decline')}>Decline</Button>}
            {mayApprove && i.state === 'approved' && <Button size="sm" type="button" disabled={busy || !said} title={said ? undefined : 'Write why first'} onClick={() => decide('revoke')}>Revoke</Button>}
            {mayAsk && <Button size="sm" type="submit" disabled={busy || !said}>Add comment</Button>}
            {mayAsk && mine && waiting && <Button size="sm" type="button" disabled={busy} onClick={() => void run(() => api.withdraw(i.id), true)}>Withdraw</Button>}
          </div>
          {mayApprove && mine && waiting && !rules.selfApproval && <p className="text-tertiary">You asked for this, so someone else has to approve it.</p>}
          {mayDecide && !said && !(waiting && mine) && <p className="text-tertiary">To {waiting ? 'decline' : 'revoke'} it, write why.</p>}
        </form>
      )}
      {error && <p role="alert" className="text-xs text-severity-critical">{error}</p>}
    </div>
  );
}
