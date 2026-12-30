import { useState, type FormEvent } from 'react';
import type { ExceptionsApi } from '../services/exceptionsApi';
import type { ExceptionRules, RiskAcceptance, Treatment } from '../types/exceptions';
import { TREATMENTS } from '../utils/exceptions';
import { Button } from './ui/Button';
import { Modal } from './ui/Modal';

const LABEL = 'block text-xs text-secondary';
const CONTROL = 'mt-1 block w-full rounded-control border border-hubble-border bg-hubble-card px-2.5 py-1.5 text-xs text-primary placeholder:text-tertiary';
const RADIO = 'flex items-start gap-2 text-xs text-secondary';

/** What failed, from the row someone asked about. */
export interface Failed {
  /** null for a node. */
  namespace: string | null;
  kind: string;
  name: string;
  /** The checks to choose from, with those that failed first chosen. */
  checks: Array<{ id: string; title: string; chosen: boolean }>;
}

/** A day from now, in UTC as the Broker counts them. */
const ahead = (days: number): string => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);

/** Asks for an exception. Nothing in the report changes until someone else approves it. */
export function ExceptionForm({ of, rules, api, onClose, onAsked }: { of: Failed; rules: ExceptionRules; api: ExceptionsApi; onClose: () => void; onAsked: (a: RiskAcceptance) => void }) {
  const node = of.namespace === null;
  const [wide, setWide] = useState(false);
  const [checks, setChecks] = useState(() => new Set(of.checks.filter((c) => c.chosen).map((c) => c.id)));
  const [treatment, setTreatment] = useState<Treatment>('accepted');
  const [reason, setReason] = useState('');
  const [mitigations, setMitigations] = useState('');
  const [evidenceUrl, setEvidenceUrl] = useState('');
  const [owner, setOwner] = useState('');
  const [expires, setExpires] = useState(() => ahead(Math.min(90, rules.maxDays - 1)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const send = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    const scope = node ? { node: wide ? '*' : of.name } : { namespace: of.namespace ?? '', ...(wide ? {} : { kind: of.kind, name: of.name }) };
    try {
      onAsked(await api.ask({ ...scope, checks: [...checks], treatment, reason, mitigations, evidenceUrl: evidenceUrl.trim(), owner, expires }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };
  const ready = checks.size > 0 && reason.trim() && owner.trim() && expires && (treatment !== 'mitigated' || mitigations.trim());

  return (
    <Modal isOpen onClose={onClose} size="lg" title="Ask for an exception" subtitle={node ? `Node ${of.name}` : `${of.namespace}/${of.name}`}>
      <form onSubmit={(e) => void send(e)} className="space-y-4 p-5">
        <p className="text-xs text-secondary">{rules.selfApproval ? 'It counts once it is approved.' : 'It counts once someone else approves it.'} Until then the check stays failing, and afterwards it shows as accepted, not as passing.</p>
        <fieldset className="space-y-1">
          <legend className="mb-1 text-xs text-secondary">For</legend>
          <label className={RADIO}><input type="radio" name="scope" checked={!wide} onChange={() => setWide(false)} />{node ? `Node ${of.name}` : `${of.kind} ${of.name}`}</label>
          <label className={RADIO}><input type="radio" name="scope" checked={wide} onChange={() => setWide(true)} />{node ? 'Every node, also ones added later' : `Everything in ${of.namespace}, also what is added later`}</label>
        </fieldset>
        <fieldset className="space-y-1">
          <legend className="mb-1 text-xs text-secondary">Checks</legend>
          {of.checks.map((c) => (
            <label key={c.id} className={RADIO}>
              <input type="checkbox" checked={checks.has(c.id)} onChange={(e) => setChecks((was) => { const next = new Set(was); if (e.target.checked) next.add(c.id); else next.delete(c.id); return next; })} />{c.title}
            </label>
          ))}
        </fieldset>
        <fieldset className="space-y-1">
          <legend className="mb-1 text-xs text-secondary">Because</legend>
          {TREATMENTS.map((t) => (
            <label key={t.id} className={RADIO}><input type="radio" name="treatment" checked={treatment === t.id} onChange={() => setTreatment(t.id)} /><span>{t.label}<span className="block text-tertiary">{t.about}</span></span></label>
          ))}
        </fieldset>
        <label className={LABEL}>Reason
          <textarea value={reason} required maxLength={500} rows={2} onChange={(e) => setReason(e.target.value)} placeholder="Why it has to be this way" className={CONTROL} />
        </label>
        <label className={LABEL}>{treatment === 'mitigated' ? 'What is done about it instead' : 'What is done about it instead, if anything'}
          <textarea value={mitigations} required={treatment === 'mitigated'} maxLength={4000} rows={3} onChange={(e) => setMitigations(e.target.value)} placeholder="Runs on its own node, and only the backup job may reach it" className={CONTROL} />
        </label>
        <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_10rem]">
          <label className={LABEL}>Owner
            <input value={owner} required maxLength={100} onChange={(e) => setOwner(e.target.value)} placeholder="The person or team that answers for it" className={CONTROL} />
          </label>
          <label className={LABEL}>Last day (UTC)
            <input type="date" value={expires} required min={ahead(0)} max={ahead(rules.maxDays)} onChange={(e) => setExpires(e.target.value)} className={CONTROL} />
          </label>
        </div>
        <label className={LABEL}>Link to evidence, if there is any
          <input type="url" value={evidenceUrl} maxLength={1000} pattern="https?://.+" title="Starts with https://" onChange={(e) => setEvidenceUrl(e.target.value)} placeholder="https://" className={CONTROL} />
        </label>
        {error && <p role="alert" className="text-xs text-severity-critical">{error}</p>}
        <div className="flex gap-2">
          <Button type="submit" size="sm" variant="primary" disabled={busy || !ready}>{busy ? 'Sending' : 'Ask for it'}</Button>
          <Button type="button" size="sm" disabled={busy} onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Modal>
  );
}
