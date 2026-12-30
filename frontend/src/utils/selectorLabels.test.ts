import { describe, expect, test } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { PodInfo } from '../types';
import { peerSelectorLabels } from './peerResolution';
import { REVISION_LABEL_KEYS, podSelector, policyAlertLines, usableWorkloadSelector } from './selectorLabels';

const labelled = { app: 'web', tier: 'edge', 'pod-template-hash': 'abc' };
// `stored` is whatever JSON the Broker holds, not necessarily a label map.
const pod = (labels: Record<string, string> | undefined, stored?: unknown) => ({
  workload_selector_labels: stored as PodInfo['workload_selector_labels'],
  pod_obj: labels ? { metadata: { labels } } : undefined,
});

describe('usableWorkloadSelector', () => {
  test('REVISION_LABEL_KEYS is the list the shared fixture pins', () => {
    const fixture = JSON.parse(fs.readFileSync(path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../../test/fixtures/generators/networkpolicy/selector_labels.json',
    ), 'utf8')) as { revision_label_keys: string[] };
    expect([...REVISION_LABEL_KEYS].sort()).toEqual(fixture.revision_label_keys);
  });

  test('a map of strings with no per-revision key that the pod carries, used whole', () => {
    const stored = { app: 'web', tier: 'edge' };
    expect(usableWorkloadSelector(stored, labelled)).toBe(stored);
  });

  test.each([
    undefined, null, {}, [], ['app'], 'app=web', 7, true,
    // Never used in part: the entries that parse would select more pods.
    { app: 'web', replicas: 3 }, { app: 'web', x: null }, { app: { name: 'web' } },
    // A ReplicaSet's own selector is no more stable than the pod's labels.
    { app: 'web', 'pod-template-hash': 'abc' }, { 'pod-template-hash': 'abc' },
    // It does not select this pod, whatever the record says.
    { app: 'web-debug' }, { app: 'web', track: 'stable' },
  ])('%j is not usable', (bad) => {
    expect(usableWorkloadSelector(bad, labelled)).toBeNull();
  });

  test('no labels on the record: nothing to check the selector against', () => {
    for (const none of [undefined, null, {}]) expect(usableWorkloadSelector({ app: 'web' }, none)).toBeNull();
  });
});

describe('podSelector', () => {
  test('a usable stored selector wins', () => {
    expect(podSelector(pod(labelled, { app: 'web' }))).toEqual({ labels: { app: 'web' }, source: 'workload' });
  });

  test.each([undefined, null, {}, ['app'], { app: 1 }, { app: 'web', 'pod-template-hash': 'abc' }, { app: 'web-debug' }])(
    "stored selector %j: the pod's own label object, with nothing taken out",
    (stored) => {
      const got = podSelector(pod(labelled, stored));
      expect(got.source).toBe('pod');
      expect(got.labels).toBe(labelled);
    },
  );

  test('neither a usable selector nor labels: none, never an empty selector', () => {
    expect(podSelector(pod(undefined))).toEqual({ labels: null, source: 'none' });
    expect(podSelector(pod({}, {}))).toEqual({ labels: null, source: 'none' });
    // A stored selector cannot be checked against a record with no labels.
    expect(podSelector(pod(undefined, { app: 'web' }))).toEqual({ labels: null, source: 'none' });
  });

  test('peerSelectorLabels follows the same rule', () => {
    const record = (stored: unknown) => ({ pod_name: 'a', pod_ip: '10.0.0.1', ...pod(labelled, stored) }) as PodInfo;
    expect(peerSelectorLabels(record({ app: 'web' }))).toEqual({ app: 'web' });
    expect(peerSelectorLabels(record(['app']))).toBe(labelled);
    expect(peerSelectorLabels(record({ app: 1 }))).toBe(labelled);
    expect(peerSelectorLabels(record({ app: 'web-debug' }))).toBe(labelled);
  });
});

describe('policyAlertLines', () => {
  const NOTE = ['This policy selects by a stored workload selector and applies to every pod carrying those labels.'];
  const WARN = ['WARNING: prod/x has no usable workload selector, so this policy selects it by all of its own labels', 'and stops matching when any of them changes.'];

  test('a leading block is raised only when it warns, and then whole', () => {
    expect(policyAlertLines(undefined, [])).toEqual([]);
    expect(policyAlertLines(NOTE, [])).toEqual([]);
    expect(policyAlertLines(WARN, [])).toEqual(WARN);
  });

  test('a WARNING above a rule is raised; a plain rule comment is not', () => {
    const rules = [
      { comments: ['WARNING: peer prod/a has no usable workload selector …'] },
      { comments: ['peer prod/b has no usable workload selector …', 'host-network peer mon/ne on node n1 — podSelector cannot match host traffic'] },
      {},
      { comments: ['WARNING: peer prod/a has no usable workload selector …'] },
    ];
    // Once each, after the leading block; the note that does not warn stays out.
    expect(policyAlertLines(NOTE, rules)).toEqual(['WARNING: peer prod/a has no usable workload selector …']);
    expect(policyAlertLines(WARN, rules)).toEqual([...WARN, 'WARNING: peer prod/a has no usable workload selector …']);
  });
});
