import type { Decision, ExceptionDetail, ExceptionRules, ExceptionWanted, RiskAcceptance } from '../types/exceptions';
import { call } from './followUpsApi';

/** Asking for exceptions of the compliance report, and deciding on them. */
export interface ExceptionsApi {
  all(namespace?: string): Promise<{ items: RiskAcceptance[]; truncated: boolean; rules: ExceptionRules }>;
  one(id: number): Promise<ExceptionDetail>;
  ask(want: ExceptionWanted): Promise<RiskAcceptance>;
  comment(id: number, text: string): Promise<RiskAcceptance>;
  withdraw(id: number): Promise<RiskAcceptance>;
  decide(id: number, decision: Decision, note: string): Promise<RiskAcceptance>;
}

const AT = '/compliance/exceptions';
const send = async (path: string, body: unknown) => (await call<{ item: RiskAcceptance }>('POST', path, body, 'exceptions')).item;

export const exceptionsApi: ExceptionsApi = {
  all: (ns) => call('GET', `${AT}${ns ? `?namespace=${encodeURIComponent(ns)}` : ''}`, undefined, 'exceptions'),
  one: (id) => call('GET', `${AT}/${id}`, undefined, 'exceptions'),
  ask: (want) => send(AT, want),
  comment: (id, text) => send(`${AT}/${id}/comments`, { text }),
  withdraw: (id) => send(`${AT}/${id}/withdraw`, {}),
  decide: (id, decision, note) => send(`${AT}/${id}/decision`, { decision, note }),
};
