import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { useCluster } from '../contexts/ClusterContext';
import { LOCAL_CLUSTER } from '../services/cluster';
import { rolesApi, type RolesApi } from '../services/rolesApi';
import type { MadeRole, RoleList, RoleRule } from '../types/roles';
import { SectionSkeleton } from './Profile/parts';
import { Button } from './ui/Button';

const TH = 'px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-tertiary whitespace-nowrap';
const TD = 'px-4 py-2.5 align-top text-xs text-secondary [overflow-wrap:anywhere]';
const CONTROL = 'mt-1 block w-full rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1.5 text-xs text-primary placeholder:text-tertiary';
const RIGHTS = [
  ['assistant', 'Use the AI assistant'],
  ['accessLog', 'Read the access log'],
  ['apiKeys', 'Make and revoke API keys'],
  ['followUps', 'Set owners, due dates and comments, and ask for exceptions'],
  ['approveExceptions', 'Approve exceptions of the compliance report'],
] as const;

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
/** Names of groups can have spaces and commas (`CN=shop,OU=Groups`), so each has a line. */
const lines = (s: string) => [...new Set(s.split('\n').map((x) => x.trim()).filter(Boolean))];
const list = (s: string) => [...new Set(s.split(/[,\s]/).map((x) => x.trim()).filter(Boolean))];

interface Draft {
  name: string; groups: string; users: string; everyone: boolean;
  all: boolean; clusters: string[]; namespaces: string;
  assistant: boolean; accessLog: boolean; apiKeys: boolean; followUps: boolean; approveExceptions: boolean;
}
const EMPTY: Draft = {
  name: '', groups: '', users: '', everyone: false, all: false, clusters: [LOCAL_CLUSTER], namespaces: '',
  assistant: false, accessLog: false, apiKeys: false, followUps: false, approveExceptions: false,
};
const draftOf = (r: RoleRule): Draft => ({
  name: r.name, groups: (r.groups ?? []).join('\n'), users: (r.users ?? []).join('\n'), everyone: r.everyone === true,
  all: r.clusters?.includes('*') ?? false, clusters: r.clusters?.length ? r.clusters.filter((c) => c !== '*') : [LOCAL_CLUSTER],
  namespaces: (r.namespaces ?? []).join(', '),
  assistant: r.assistant === true, accessLog: r.accessLog === true, apiKeys: r.apiKeys === true, followUps: r.followUps === true, approveExceptions: r.approveExceptions === true,
});
function ruleOf(d: Draft): RoleRule {
  const [groups, users, namespaces] = [lines(d.groups), lines(d.users), list(d.namespaces)];
  return {
    name: d.name.trim(),
    ...(groups.length ? { groups } : {}), ...(users.length ? { users } : {}), ...(d.everyone ? { everyone: true } : {}),
    clusters: d.all ? ['*'] : d.clusters,
    ...(namespaces.length ? { namespaces } : {}),
    ...Object.fromEntries(RIGHTS.filter(([k]) => d[k]).map(([k]) => [k, true])),
  };
}

function Rule({ role, nameOf }: { role: RoleRule; nameOf: (id: string) => string }) {
  const who = [...(role.everyone ? ['Everyone signed in'] : []), ...(role.groups ?? []).map((g) => `Group ${g}`), ...(role.users ?? [])];
  const clusters = role.clusters?.includes('*') ? 'All clusters' : (role.clusters?.length ? role.clusters : [LOCAL_CLUSTER]).map(nameOf).join(', ');
  const rights = [...RIGHTS.filter(([k]) => role[k]).map(([, l]) => l), ...(role.editRoles ? ['Edit roles'] : [])];
  return (
    <>
      <td className={TD}>{who.join(', ')}</td>
      <td className={TD}>{clusters}<p className="text-[11px] text-tertiary">{role.namespaces?.length ? role.namespaces.join(', ') : 'All namespaces'}</p></td>
      <td className={TD}>{rights.length ? rights.join(', ') : 'Look only'}</td>
    </>
  );
}

function Table({ label, note, children }: { label: string; note: string; children: React.ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-hubble-border bg-hubble-card">
      <table className="w-full min-w-[40rem]" aria-label={label}>
        <caption className="px-4 py-3 text-left"><span className="block text-sm font-semibold text-primary">{label}</span><span className="block text-xs text-tertiary">{note}</span></caption>
        <thead className="border-y border-hubble-border"><tr>{['Role', 'For', 'Sees', 'May also', ''].map((h) => <th key={h} className={TH}>{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-hubble-border">{children}</tbody>
      </table>
    </div>
  );
}

/** Who sees what in this UI. For people whose role in the chart's values has `editRoles`. */
export function RolesView({ refreshTick, api = rolesApi }: { refreshTick?: number; api?: RolesApi }) {
  const { clusters } = useCluster();
  const nameOf = (id: string) => clusters.find((c) => c.id === id)?.name ?? id;
  const [data, setData] = useState<RoleList | null>(null);
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  /** The one being changed; null for a new one. */
  const [of, setOf] = useState<MadeRole | null>(null);
  const [asking, setAsking] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const seq = useRef(0);

  const load = useCallback(async () => {
    const id = ++seq.current;
    try {
      const r = await api.list();
      if (id === seq.current) { setData(r); setError(''); }
    } catch (e) {
      if (id === seq.current) setError(message(e));
    }
  }, [api]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- fetch on mount and Refresh
    void load();
    return () => { seq.current += 1; };
  }, [load, refreshTick]);

  const change = async (what: () => Promise<void>, done: string) => {
    setBusy(true);
    setSaid('');
    let failed = '';
    try { await what(); } catch (e) { failed = message(e); }
    await load();
    // Last: reading the list clears the error.
    if (failed) setError(failed);
    else { setSaid(done); setDraft(null); setAsking(null); }
    setBusy(false);
  };
  const save = (e: FormEvent) => {
    e.preventDefault();
    if (!draft) return;
    const rule = ruleOf(draft);
    void change(() => api.save(rule, of?.id), `Saved ${rule.name}. It counts now. With more than one UI server, the others follow within 15 seconds.`);
  };
  const open = (m: MadeRole | null) => { setOf(m); setDraft(m?.role ? draftOf(m.role) : EMPTY); setSaid(''); setError(''); setAsking(null); };
  const set = (p: Partial<Draft>) => setDraft((d) => d && { ...d, ...p });
  /** Those the role had when it was opened and this page does not know. They stay in view, to be taken out. */
  const gone = (of?.role?.clusters ?? []).filter((id) => id !== '*' && !clusters.some((c) => c.id === id));
  const limited = draft !== null && list(draft.namespaces).length > 0;
  const local = draft !== null && (draft.all || draft.clusters.includes(LOCAL_CLUSTER));

  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-6xl space-y-5 px-4 py-6 sm:px-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="max-w-3xl">
            <h2 className="text-base font-semibold text-primary">Roles</h2>
            <p className="mt-0.5 text-xs text-tertiary">Who sees what in this UI. Someone with several roles has all of them together, and someone with none sees nothing.</p>
          </div>
          {!draft && data && <Button size="sm" variant="primary" onClick={() => open(null)}>New role</Button>}
        </div>

        {error && <p role="alert" className="text-xs text-severity-critical">{error}</p>}
        {said && <p role="status" className="text-xs text-primary">{said}</p>}
        {data?.problem && <p role="alert" className="text-xs text-severity-medium">The roles made here could not be read just now ({data.problem}). What was read before still counts.</p>}
        {data?.people && (
          <p className="text-xs text-secondary">
            {data.people.people
              ? `Your identity provider has sent ${data.people.people} people, ${data.people.active} of them active. Their groups are the ones it sent last${data.people.changedAt ? `, on ${new Date(data.people.changedAt).toLocaleString()}` : ''}.`
              : 'SCIM is on, but your identity provider has not sent anyone yet. Until it does, groups come from the sign-in.'}
            {data.people.problem && ` They could not be read just now (${data.people.problem}), so those from before count.`}
          </p>
        )}
        {!data && !error && <SectionSkeleton rows={4} />}

        {draft && data && (
          <form onSubmit={save} aria-label={of ? `Change ${of.name}` : 'New role'} className="space-y-4 rounded-lg border border-hubble-accent bg-hubble-card p-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="text-xs text-secondary">Name
                <input required maxLength={100} value={draft.name} disabled={of !== null} onChange={(e) => set({ name: e.target.value })} placeholder="Shop team" className={CONTROL} />
              </label>
              <label className="text-xs text-secondary">Only these namespaces
                <input value={draft.namespaces} onChange={(e) => set({ namespaces: e.target.value })} placeholder="All of them" spellCheck={false} className={CONTROL} />
              </label>
              <label className="text-xs text-secondary">Groups, as your identity provider names them, one per line
                <textarea rows={2} value={draft.groups} onChange={(e) => set({ groups: e.target.value })} placeholder={'shop\nshop-oncall'} spellCheck={false} className={CONTROL} />
              </label>
              <label className="text-xs text-secondary">People, by email address, one per line
                <textarea rows={2} value={draft.users} onChange={(e) => set({ users: e.target.value })} placeholder="ann@example.com" spellCheck={false} className={CONTROL} />
              </label>
            </div>
            <label className="flex items-center gap-2 text-xs text-secondary"><input type="checkbox" checked={draft.everyone} onChange={(e) => set({ everyone: e.target.checked })} />For everyone who is signed in</label>
            {(clusters.length > 1 || gone.length > 0) && (
              <fieldset className="text-xs text-secondary">
                <legend className="mb-1 text-[11px] text-tertiary">Clusters</legend>
                <span className="flex flex-wrap gap-x-4 gap-y-1">
                  <label className="inline-flex items-center gap-1.5"><input type="checkbox" checked={draft.all} onChange={(e) => set({ all: e.target.checked })} />All, also later ones</label>
                  {[...clusters, ...gone.map((id) => ({ id, name: `${id} (not set up, or not open to you)` }))].map((c) => (
                    <label key={c.id} className="inline-flex items-center gap-1.5">
                      <input type="checkbox" disabled={draft.all} checked={draft.all || draft.clusters.includes(c.id)} onChange={(e) => set({ clusters: e.target.checked ? [...draft.clusters, c.id] : draft.clusters.filter((x) => x !== c.id) })} />{c.name}
                    </label>
                  ))}
                </span>
              </fieldset>
            )}
            <fieldset className="text-xs text-secondary">
              <legend className="mb-1 text-[11px] text-tertiary">May also</legend>
              <span className="flex flex-wrap gap-x-4 gap-y-1">
                {RIGHTS.map(([k, label]) => {
                  const why = k !== 'assistant' && !data.can[k] ? 'no role in the chart has it, so it is not set up'
                    : !local ? `only in ${nameOf(LOCAL_CLUSTER)}`
                    : limited && k !== 'followUps' && k !== 'approveExceptions' ? 'not with single namespaces' : '';
                  return (
                    <label key={k} className={`inline-flex items-center gap-1.5 ${why ? 'text-tertiary' : ''}`}>
                      <input type="checkbox" disabled={why !== '' && !draft[k]} checked={draft[k]} onChange={(e) => set({ [k]: e.target.checked })} />{label}{why && ` (${why})`}
                    </label>
                  );
                })}
              </span>
            </fieldset>
            <div className="flex gap-2">
              <Button type="submit" size="sm" variant="primary" disabled={busy || !draft.name.trim() || (!draft.all && !draft.clusters.length)}>{of ? 'Save' : 'Create role'}</Button>
              <Button type="button" size="sm" disabled={busy} onClick={() => { setDraft(null); setError(''); }}>Cancel</Button>
            </div>
          </form>
        )}

        {data && (
          <>
            <Table label="Made here" note={data.items.length ? 'Changed on this page.' : 'None yet.'}>
              {data.items.map((m) => m.role && (
                <tr key={m.id}>
                  <td className={TD}><span className="font-medium text-primary">{m.name}</span><p className="text-[11px] text-tertiary">{m.changedBy || 'unknown'}, {new Date(m.changedAt).toLocaleString()}</p>
                    {m.problem && <p className="text-[11px] text-severity-medium">Gives nobody anything: {m.problem}</p>}</td>
                  <Rule role={m.role} nameOf={nameOf} />
                  <td className={`${TD} whitespace-nowrap text-right`}>
                    {asking === m.id ? (
                      <span className="inline-flex gap-2">
                        <Button size="sm" disabled={busy} onClick={() => void change(() => api.remove(m.name, m.id), `Removed ${m.name}.`)}>Remove {m.name}</Button>
                        <Button size="sm" disabled={busy} onClick={() => setAsking(null)}>Keep</Button>
                      </span>
                    ) : (
                      <span className="inline-flex gap-2">
                        <Button size="sm" aria-label={`Change ${m.name}`} disabled={busy} onClick={() => open(m)}>Change</Button>
                        <Button size="sm" aria-label={`Remove ${m.name}…`} disabled={busy} onClick={() => setAsking(m.id)}>Remove…</Button>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
            <Table label="From the chart's values" note="These can only be changed there (frontend.roles.rules), so nobody can lock themselves out here.">
              {data.fixed.map((r) => (
                <tr key={r.name}><td className={`${TD} font-medium text-primary`}>{r.name}</td><Rule role={r} nameOf={nameOf} /><td className={TD} /></tr>
              ))}
            </Table>
            {data.history.length > 0 && (
              <details className="rounded-lg border border-hubble-border bg-hubble-card px-4 py-3 text-xs text-secondary">
                <summary className="cursor-pointer font-semibold text-primary">Last changes</summary>
                <ol className="mt-2 space-y-1.5">
                  {data.history.map((m) => (
                    <li key={m.id} className="[overflow-wrap:anywhere]">
                      {new Date(m.changedAt).toLocaleString()}: {m.changedBy || 'unknown'} {m.role ? 'set' : 'removed'} <strong>{m.name}</strong>
                      {m.role && <code className="block font-mono text-[11px] text-tertiary">{JSON.stringify(m.role)}</code>}
                    </li>
                  ))}
                </ol>
              </details>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export default RolesView;
