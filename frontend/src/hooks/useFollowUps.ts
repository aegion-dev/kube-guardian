import { useCallback, useEffect, useMemo, useState } from 'react';
import { NoFollowUps, type FollowUpsApi } from '../services/followUpsApi';
import type { FollowUp } from '../types/followUps';
import { bareId } from '../utils/followUps';

interface State { key: string; items: FollowUp[]; problem: string | null }

/** The follow-ups of a workload, by finding (`bareId`). A Broker without them has none. */
export function useFollowUps(ns: string, kind: string, name: string, refreshTick: number | undefined, api: FollowUpsApi) {
  const key = `${ns}/${kind}/${name}`;
  const [state, setState] = useState<State>({ key, items: [], problem: null });
  useEffect(() => {
    let gone = false;
    api.of({ ns, kind, name })
      .then((items) => { if (!gone) setState({ key, items, problem: null }); })
      .catch((e: unknown) => {
        if (gone) return;
        const problem = e instanceof NoFollowUps ? null : e instanceof Error ? e.message : String(e);
        // What was read before stays, and so does what someone is writing.
        setState((s) => ({ key, items: s.key === key ? s.items : [], problem }));
      });
    return () => { gone = true; };
  }, [api, key, ns, kind, name, refreshTick]);
  const put = useCallback((f: FollowUp) => {
    setState((s) => (s.key === key ? { ...s, items: [...s.items.filter((i) => i.findingId !== f.findingId), f] } : s));
  }, [key]);
  const known = state.key === key;
  const byFinding = useMemo(() => new Map(known ? state.items.map((f) => [bareId(f.findingId), f] as const) : []), [known, state.items]);
  return { byFinding, problem: known ? state.problem : null, put };
}
