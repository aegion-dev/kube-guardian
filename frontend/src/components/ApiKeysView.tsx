import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { KeyRound } from 'lucide-react';
import { limitIn, useAccess } from '../contexts/AccessContext';
import { useCluster } from '../contexts/ClusterContext';
import { LOCAL_CLUSTER } from '../services/cluster';
import { apiKeysApi, type ApiKeysApi } from '../services/apiKeysApi';
import type { ApiKey, ApiKeyList } from '../types/apiKeys';
import { SectionSkeleton } from './Profile/parts';
import { Button } from './ui/Button';
import { CopyButton } from './ui/CopyButton';
import { EmptyState } from './ui/EmptyState';

const TH = 'px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-tertiary whitespace-nowrap';
const TD = 'px-4 py-2.5 align-top text-xs text-secondary';
const CONTROL = 'rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1.5 text-xs text-primary placeholder:text-tertiary';
const DAY = 86_400_000;
const DAYS = [30, 90, 180, 366];

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const day = (t: string) => new Date(t).toLocaleDateString();

function stateOf(k: ApiKey, now: number): { text: string; tone: string; usable: boolean } {
  if (k.revokedAt) return { text: `Revoked ${day(k.revokedAt)}${k.revokedBy ? ` by ${k.revokedBy}` : ''}`, tone: 'text-tertiary', usable: false };
  const left = new Date(k.expiresAt).getTime() - now;
  if (left <= 0) return { text: `Expired ${day(k.expiresAt)}`, tone: 'text-tertiary', usable: false };
  return { text: `Until ${day(k.expiresAt)}`, tone: left < 14 * DAY ? 'text-severity-medium' : 'text-primary', usable: true };
}

interface Props {
  refreshTick?: number;
  api?: ApiKeysApi;
  /** Opens the access log, for someone who may read it. */
  onOpenLog?: () => void;
}

/** Keys that let programs outside the cluster read this one. Only for a role that includes it. */
export function ApiKeysView({ refreshTick, api = apiKeysApi, onOpenLog }: Props) {
  const { clusters } = useCluster();
  const access = useAccess();
  // Those this person sees whole: the Broker refuses the rest.
  const others = clusters.filter((c) => c.id !== LOCAL_CLUSTER && limitIn(access, c.id) === null);
  const [also, setAlso] = useState<string[]>([]);
  const [data, setData] = useState<ApiKeyList | null>(null);
  const [now, setNow] = useState(0);
  const [error, setError] = useState('');
  const [name, setName] = useState('');
  const [days, setDays] = useState(90);
  const [only, setOnly] = useState('');
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState<number | null>(null);
  const [made, setMade] = useState<{ name: string; key: string; namespace?: string } | null>(null);
  const seq = useRef(0);

  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const r = await api.list();
      if (id !== seq.current) return;
      setData(r);
      setNow(Date.now());
      setError('');
    } catch (e) {
      if (id === seq.current) setError(message(e));
    }
  }, [api]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and Refresh
    void load();
    return () => { seq.current += 1; };
  }, [load, refreshTick]);

  const change = async (what: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try {
      await what();
      await load();
    } catch (e) {
      // The list first: it can say what became of it, and clears the error.
      await load();
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };
  const make = (e: FormEvent) => {
    e.preventDefault();
    const namespaces = only.split(/[\s,]+/).filter(Boolean);
    void change(async () => {
      const r = await api.make({ name: name.trim(), expiresInDays: days, ...(namespaces.length ? { namespaces } : {}), ...(also.length ? { clusters: also } : {}) });
      setMade({ name: r.item.name, key: r.key, namespace: r.item.namespaces?.[0] });
      setName('');
      setOnly('');
      setAlso([]);
    });
  };

  // Not with the key in it: that would end up in the shell's history.
  const example = made && `curl -H "Authorization: Bearer $KGUARDIAN_API_KEY" "${window.location.origin}/v1/workloads${made.namespace ? `?namespace=${made.namespace}` : ''}"`;
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-6 space-y-5">
        <div className="max-w-3xl">
          <h2 className="text-base font-semibold text-primary">API keys</h2>
          <p className="text-xs text-tertiary mt-0.5">
            For programs outside the cluster, such as a dashboard or a ticket system. A key reads this cluster's data{others.length > 0 && ', and that of others you choose,'} under <code className="font-mono text-[11px]">/v1</code> on this address. It cannot change anything, open this UI or use the assistant.
            {' '}What is read with a key is in the {onOpenLog ? <button type="button" onClick={onOpenLog} className="underline hover:text-primary">access log</button> : 'access log'} under its name.
          </p>
        </div>

        {made && (
          <section aria-label="New key" className="rounded-lg border border-hubble-accent bg-hubble-card p-4 space-y-3">
            <p role="status" className="text-xs text-primary">Copy the key for {made.name} now. It is not stored, so it cannot be shown again.</p>
            <div className="flex items-start gap-2">
              <code data-testid="new-key" className="min-w-0 flex-1 rounded-control border border-hubble-border bg-hubble-dark px-2.5 py-1.5 font-mono text-xs text-primary [overflow-wrap:anywhere]">{made.key}</code>
              <CopyButton text={made.key} label="Copy key" />
            </div>
            <div className="flex items-start gap-2">
              <code className="min-w-0 flex-1 font-mono text-[11px] text-tertiary [overflow-wrap:anywhere]">{example}</code>
              <CopyButton text={example ?? ''} label="Copy example" />
            </div>
            <Button size="sm" onClick={() => setMade(null)}>I have copied it</Button>
          </section>
        )}

        {error && <p role="alert" className="text-xs text-severity-critical">{error}</p>}
        {!data && !error && <SectionSkeleton rows={4} />}
        {data && !data.enabled && <p role="alert" className="text-xs text-severity-medium">The Broker takes no API keys (broker.apiKeys.enabled is false). None of these works.</p>}

        {data?.enabled && !made && (
          <form onSubmit={make} className="flex flex-wrap items-end gap-3 rounded-lg border border-hubble-border bg-hubble-card p-4">
            <label className="flex flex-col gap-1 text-[11px] text-tertiary w-full sm:w-56">What is it for?
              <input required maxLength={60} pattern="[A-Za-z0-9 ._\-]+" title="Letters, digits, spaces, dots, dashes and underscores" value={name} onChange={(e) => setName(e.target.value)} placeholder="grafana" className={CONTROL} />
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-tertiary">Valid for
              <select value={days} onChange={(e) => setDays(Number(e.target.value))} className={CONTROL}>
                {DAYS.filter((d) => d <= data.maxDays).map((d) => <option key={d} value={d}>{d === 366 ? '1 year' : `${d} days`}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-tertiary w-full sm:w-64">Only these namespaces
              <input value={only} onChange={(e) => setOnly(e.target.value)} placeholder="all of them" className={CONTROL} />
            </label>
            {others.length > 0 && (
              <fieldset className="w-full text-xs text-secondary">
                <legend className="mb-1 text-[11px] text-tertiary">Also for these clusters{only.trim() && ', with the same namespaces'}</legend>
                <span className="flex flex-wrap gap-x-4 gap-y-1">
                  {others.map((c) => (
                    <label key={c.id} className="inline-flex items-center gap-1.5">
                      <input type="checkbox" checked={also.includes(c.id)} onChange={(e) => setAlso((a) => (e.target.checked ? [...a, c.id] : a.filter((x) => x !== c.id)))} />
                      {c.name}
                    </label>
                  ))}
                </span>
              </fieldset>
            )}
            <Button type="submit" variant="primary" size="sm" disabled={busy || !name.trim()}>{busy ? 'Working…' : 'Create key'}</Button>
          </form>
        )}

        {data && data.items.length === 0 && <EmptyState icon={KeyRound} title="No keys yet" description="Nothing outside the cluster can read this one through the API." />}
        {data && data.items.length > 0 && (
          <div className="relative overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
            <table className="w-full" aria-label="API keys">
              <thead className="border-b border-hubble-border">
                <tr><th className={TH}>Key</th><th className={TH}>Reads</th><th className={TH}>Last used</th><th className={TH}>Valid</th><th className={TH}><span className="sr-only">Actions</span></th></tr>
              </thead>
              <tbody className="divide-y divide-hubble-border">
                {data.items.map((k) => {
                  const s = stateOf(k, now);
                  return (
                    <tr key={k.id}>
                      <td className={`${TD} min-w-[11rem]`}>
                        <p className={`${s.usable ? 'text-primary' : 'text-tertiary'} [overflow-wrap:anywhere]`}>{k.name}</p>
                        <p className="text-[11px] text-tertiary [overflow-wrap:anywhere]"><span className="font-mono">{k.hint}…</span> by {k.createdBy || 'the CLI'}, {day(k.createdAt)}</p>
                      </td>
                      <td className={`${TD} min-w-[9rem] [overflow-wrap:anywhere]`}>{k.namespaces ? k.namespaces.join(', ') : 'All namespaces'}
                        {k.clusters && k.clusters.length > 0 && <p className="text-[11px] text-tertiary">Also in {k.clusters.map((id) => clusters.find((c) => c.id === id)?.name ?? `${id} (not set up, or not for your role)`).join(', ')}</p>}
                      </td>
                      <td className={`${TD} whitespace-nowrap`}>{k.lastUsedAt ? <time dateTime={k.lastUsedAt}>{new Date(k.lastUsedAt).toLocaleString()}</time> : 'Never'}</td>
                      <td className={`${TD} ${s.tone} min-w-[8rem]`}>{s.text}</td>
                      <td className={`${TD} whitespace-nowrap text-right`}>
                        {s.usable && (asking === k.id ? (
                          <span className="inline-flex items-center gap-2">
                            <span>Stops working at once.</span>
                            <Button size="sm" variant="danger" disabled={busy} onClick={() => void change(async () => { await api.revoke(k.id); setAsking(null); })}>Revoke {k.name}</Button>
                            <Button size="sm" onClick={() => setAsking(null)}>Keep</Button>
                          </span>
                        ) : (
                          <Button size="sm" aria-label={`Revoke ${k.name}`} onClick={() => setAsking(k.id)}>Revoke</Button>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {data?.enabled && <p className="text-[11px] text-tertiary">A key may make {data.requestsPerMinute} requests a minute. “Last used” can be a minute behind.</p>}
      </div>
    </div>
  );
}

export default ApiKeysView;
