import { useEffect, useState } from 'react';
import { vulnErrorKind, vulnErrorMessage, type VulnApi } from '../services/vulnApi';
import type { ComplianceCount, ComplianceHistory } from '../types/compliance';

const DAY_MS = 86_400_000;
const SPAN = 90;
const HEIGHT = 96;
const LABEL: Record<ComplianceCount['status'], string> = { failing: 'Failing', unknown: 'Unknown', accepted: 'Accepted', passing: 'Passing' };

const side = (c: ComplianceCount | null) => (c ? `${LABEL[c.status].toLowerCase()}${c.fail ? ` (${c.fail})` : ''}` : 'not checked');

/**
 * Failing and unknown controls per day. Both are drawn, so losing evidence
 * does not look like an improvement. A day without a record stays empty.
 */
export function ComplianceTrend({ framework, namespace, api, refreshTick }: { framework: string; namespace?: string; api: VulnApi; refreshTick?: number }) {
  const [h, setH] = useState<ComplianceHistory | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [at, setAt] = useState<number | null>(null);
  useEffect(() => {
    const ctl = new AbortController();
    api.getComplianceHistory({ framework, namespace, days: SPAN }, ctl.signal).then(
      (r) => {
        if (ctl.signal.aborted) return;
        setH(r);
        setError(null);
      },
      (e) => {
        if (!ctl.signal.aborted) setError(e);
      },
    );
    return () => ctl.abort();
  }, [api, framework, namespace, refreshTick]);

  // A Broker without history: the report above is still whole.
  if (error && vulnErrorKind(error) === 'unsupported') return null;
  if (!h && !error) return null;
  const head = <h3 className="text-sm font-medium text-primary">History</h3>;
  const box = 'rounded-surface border border-hubble-border bg-hubble-card px-4 py-3 space-y-2';
  if (!h) return <section aria-label="History" className={box}>{head}<p role="alert" className="text-xs text-severity-critical">Could not read the history: {vulnErrorMessage(error)}</p></section>;
  if (h.days.length < 2) {
    return (
      <section aria-label="History" className={box}>
        {head}
        <p className="text-xs text-secondary">{h.keptDays === 0 ? 'History is turned off (broker.compliance.historyDays).' : h.days.length === 0 ? 'Nothing recorded yet. The Broker records this every hour.' : `Recorded since ${h.days[0].day}. Changes show from the second day on.`}</p>
      </section>
    );
  }

  const end = Date.parse(h.today);
  const byDay = new Map(h.days.map((d) => [d.day, d]));
  // From the first record, so a new install is not mostly empty; 14 at least.
  const span = Math.min(SPAN, Math.max(14, Math.round((end - Date.parse(h.days[0].day)) / DAY_MS) + 1));
  const slots = Array.from({ length: span }, (_, i) => new Date(end - (span - 1 - i) * DAY_MS).toISOString().slice(0, 10));
  const top = Math.max(1, ...h.days.map((d) => d.summary.failing + d.summary.unknown));
  const px = (n: number) => (n / top) * HEIGHT;
  const last = h.days[h.days.length - 1];
  const shownDay = at === null ? last.day : slots[at];
  const shown = byDay.get(shownDay);
  const upgraded = h.days[0].brokerVersion !== last.brokerVersion;
  return (
    <section aria-label="History" className={box}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        {head}
        <ul className="flex gap-4 text-xs text-secondary">
          <li className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-severity-critical" aria-hidden="true" />Failing controls</li>
          <li className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm bg-severity-low" aria-hidden="true" />Unknown controls</li>
        </ul>
      </div>
      <div className="flex gap-2">
        <div className="flex flex-col justify-between text-right text-[11px] leading-none text-tertiary tabular-nums" style={{ height: HEIGHT }} aria-hidden="true"><span>{top}</span><span>0</span></div>
        <div className="min-w-0 flex-1">
          <div
            role="slider"
            aria-label="Day"
            aria-orientation="horizontal"
            aria-valuemin={0}
            aria-valuemax={span - 1}
            aria-valuenow={at ?? span - 1}
            aria-valuetext={shown ? `${shownDay}: ${shown.summary.failing} failing, ${shown.summary.unknown} unknown` : `${shownDay}: nothing recorded`}
            tabIndex={0}
            className="flex items-end border-b border-hubble-border-strong"
            style={{ height: HEIGHT }}
            onMouseLeave={() => setAt(null)}
            onBlur={() => setAt(null)}
            onKeyDown={(e) => {
              const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
              if (!step) return;
              e.preventDefault();
              setAt(Math.min(span - 1, Math.max(0, (at ?? span - 1) + step)));
            }}
          >
            {slots.map((day, i) => {
              const d = byDay.get(day);
              return (
                <div key={day} data-testid="day" data-recorded={Boolean(d)} onMouseEnter={() => setAt(i)} className={`flex h-full min-w-0 flex-1 flex-col items-center justify-end px-px ${at === i ? 'bg-hubble-border/60' : ''}`}>
                  {d && d.summary.unknown > 0 && <div className="w-full max-w-6 rounded-t-sm bg-severity-low" style={{ height: px(d.summary.unknown) - (d.summary.failing ? 2 : 0) }} />}
                  {d && d.summary.failing > 0 && <div className={`w-full max-w-6 bg-severity-critical ${d.summary.unknown > 0 ? 'mt-0.5' : 'rounded-t-sm'}`} style={{ height: px(d.summary.failing) }} />}
                </div>
              );
            })}
          </div>
          <div className="mt-1 flex justify-between text-[11px] text-tertiary"><span>{slots[0]}</span><span>{slots[span - 1]}</span></div>
        </div>
      </div>
      <p className="text-xs text-secondary" data-testid="day-detail">
        <span className="text-primary">{shownDay}</span>: {shown ? `${shown.summary.failing} failing, ${shown.summary.unknown} unknown, ${shown.summary.accepted} accepted, ${shown.summary.passing} passing, over ${shown.workloads.total} workload${shown.workloads.total === 1 ? '' : 's'}.` : 'nothing recorded.'}
      </p>
      {upgraded && <p className="text-xs text-tertiary">The Broker was upgraded from {h.days[0].brokerVersion} to {last.brokerVersion} in this time, and its checks may have changed.</p>}
      {h.changes.length === 0 ? (
        <p className="text-xs text-secondary">No control changed since {h.days[0].day}.</p>
      ) : (
        <details className="text-xs">
          <summary className="cursor-pointer text-secondary">{h.changes.length} control{h.changes.length === 1 ? '' : 's'} changed since {h.days[0].day}</summary>
          <div className="mt-2 overflow-x-auto">
            <table className="w-full">
              <thead><tr className="text-left text-tertiary">{['Control', h.days[0].day, last.day].map((t) => <th key={t} scope="col" className="pr-4 py-1 font-medium">{t}</th>)}</tr></thead>
              <tbody>
                {h.changes.map((c) => (
                  <tr key={c.id} className="border-t border-hubble-border/50 align-top">
                    <td className="pr-4 py-1 text-primary"><span className="font-mono text-tertiary">{c.id}</span> {c.title}</td>
                    <td className="pr-4 py-1 text-secondary">{side(c.from)}</td>
                    <td className="py-1 text-secondary">{side(c.to)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-1 text-tertiary">In brackets: failing workloads.</p>
          </div>
        </details>
      )}
    </section>
  );
}
