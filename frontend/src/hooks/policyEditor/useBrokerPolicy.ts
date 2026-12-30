import { useCallback, useEffect, useRef, useState } from 'react';
import type { PodNodeData } from '../../types';
import { policyReadFailure, type Generated } from '../../utils/brokerPolicy';

/**
 * The policy an editor starts from. It is read once for each pod: a refresh of
 * the pod list must not undo what was edited.
 */
export function useBrokerPolicy<P>(pod: PodNodeData | null, isOpen: boolean, read: (pod: PodNodeData) => Promise<Generated<P>>) {
  const [policy, setPolicy] = useState<P | null>(null);
  const [made, setMade] = useState<{ flows: number; truncated: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const readFor = useRef<string | null>(null);
  const latest = useRef(0);

  const load = useCallback((node: PodNodeData) => {
    const turn = ++latest.current;
    readFor.current = node.id;
    setIsLoading(true);
    setError(null);
    // Never one pod's policy under another's name.
    setPolicy(null);
    setMade(null);
    read(node)
      .then(
        ({ policy: p, ...rest }) => {
          if (turn !== latest.current) return;
          setPolicy(p);
          setMade(rest);
        },
        (e) => {
          if (turn !== latest.current) return;
          console.error('Error reading the policy:', e);
          setError(policyReadFailure(e));
          // Opening the editor again asks again.
          readFor.current = null;
        },
      )
      .finally(() => {
        if (turn === latest.current) setIsLoading(false);
      });
  }, [read]);

  const failed = error !== null;
  const wasOpen = useRef(false);
  useEffect(() => {
    const opened = isOpen && !wasOpen.current;
    wasOpen.current = isOpen;
    if (!isOpen || !pod || pod.id === readFor.current) return;
    // After a failure only opening it or "Try again" asks again, not every
    // refresh of the pod list.
    if (failed && !opened) return;
    load(pod);
  }, [isOpen, pod, failed, load]);

  const retry = () => {
    if (pod) load(pod);
  };
  return { policy, setPolicy, made, error, retry, isLoading };
}
