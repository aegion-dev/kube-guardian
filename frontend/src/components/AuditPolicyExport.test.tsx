// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { AuditPolicies } from '../types/auditPolicies';

const getAuditPolicies = vi.fn<() => Promise<AuditPolicies>>();
vi.mock('../services/api', () => ({ default: { getAuditPolicies: () => getAuditPolicies() } }));
const downloadText = vi.fn();
vi.mock('../utils/downloadText', () => ({ downloadText: (...a: unknown[]) => downloadText(...a) }));

import { AuditPolicyExport } from './AuditPolicyExport';

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const answer: AuditPolicies = {
  available: true,
  reason: null,
  policies: [
    { kind: 'AuditNetworkPolicy', namespace: 'shop', name: 'web', problem: null, documents: [{ namespace: 'shop', replaces: true, yaml: 'name: web\n' }] },
    {
      kind: 'AuditClusterNetworkPolicy', namespace: null, name: 'base', problem: null,
      documents: [{ namespace: 'pay', replaces: false, yaml: 'namespace: pay\n' }, { namespace: 'shop', replaces: null, yaml: 'namespace: shop\n' }],
    },
    { kind: 'AuditClusterNetworkPolicy', namespace: null, name: 'none', problem: 'no namespace matches its namespaceSelector', documents: [] },
  ],
};
const open = (selected: string, partial = false) =>
  render(<AuditPolicyExport selected={selected} denied={new Map([['shop/web', 3]])} denialsPartial={partial} onClose={() => {}} />);
const save = () => screen.getByRole('button', { name: 'Download YAML' }) as HTMLButtonElement;

test('starts with the policy looked at, and says what applying it does', async () => {
  getAuditPolicies.mockResolvedValue(answer);
  open('shop/web', true);
  await screen.findByText(/At least 3 observed connections would have been denied/);
  expect(screen.getByText(/a NetworkPolicy named web in shop already/)).toBeTruthy();
  fireEvent.click(save());
  expect(downloadText).toHaveBeenCalledWith('shop-web-networkpolicy.yaml', 'name: web\n');
});

test('a cluster policy is one document for each namespace', async () => {
  getAuditPolicies.mockResolvedValue(answer);
  open('base');
  await screen.findByText(/one for each of the 2 this policy is about now/);
  expect(screen.queryByText(/would have been denied|already/)).toBeNull();
  fireEvent.click(save());
  expect(downloadText).toHaveBeenCalledWith('base-networkpolicy.yaml', 'namespace: pay\n---\nnamespace: shop\n');
  fireEvent.change(screen.getByRole('combobox'), { target: { value: 'none' } });
  expect(screen.getByText(/no namespace matches/)).toBeTruthy();
  expect(save().disabled).toBe(true);
});

test('no evaluator, an older Broker and no policy are three different things', async () => {
  getAuditPolicies.mockResolvedValueOnce({ available: false, reason: 'no evaluator is configured', policies: [] });
  open('');
  expect((await screen.findByRole('alert')).textContent).toMatch(/no evaluator is configured/);
  cleanup();
  getAuditPolicies.mockRejectedValueOnce({ response: { status: 404 } });
  open('');
  expect((await screen.findByRole('alert')).textContent).toMatch(/older than 1.21.0/);
  cleanup();
  getAuditPolicies.mockResolvedValueOnce({ available: true, reason: null, policies: [] });
  open('');
  await screen.findByText('No audit policies');
});
