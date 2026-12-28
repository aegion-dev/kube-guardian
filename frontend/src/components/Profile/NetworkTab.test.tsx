// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import { NetworkTab } from './NetworkTab';
import { vulnCapture } from '../../fixtures/vulns';
import type { AppliedPolicies, WorkloadProfile } from '../../types/profile';

afterEach(cleanup);

const dim = vulnCapture<WorkloadProfile>('profile-checkout').body.dimensions.network;
const applied: AppliedPolicies = {
  ingress: { state: 'restricted', policies: ['NetworkPolicy/default-deny'], reason: '' },
  egress: { state: 'open', policies: [], reason: 'no policy selects it' },
  cniEnforcement: 'enforced',
  pods: 2,
  reportedAt: new Date().toISOString(),
};
const show = (enforced: AppliedPolicies | null) => render(<NetworkTab dim={{ ...dim, policy: { ...dim.policy, enforced } }} />);

test('applied policies are named, with the reason a side is open', () => {
  show(applied);
  const list = within(screen.getByLabelText('Applied policies'));
  expect(list.getByText('Restricted')).toBeTruthy();
  expect(list.getByText('NetworkPolicy/default-deny')).toBeTruthy();
  expect(list.getByText(/no policy selects it/)).toBeTruthy();
  expect(list.queryByText('Enforcement')).toBeNull();
});

test('a policy the CNI does not enforce is not shown as protection', () => {
  show({ ...applied, cniEnforcement: 'unenforced' });
  expect(screen.getByText(/these have no effect/)).toBeTruthy();
});

test('nothing reported says so', () => {
  show(null);
  expect(screen.queryByLabelText('Applied policies')).toBeNull();
  expect(screen.getByText(/not reported to the Broker/)).toBeTruthy();
});
