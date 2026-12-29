// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import { NetworkTab } from './NetworkTab';
import { vulnCapture } from '../../fixtures/vulns';
import type { AppliedPolicies, DnsNames, OutsideAccess, WorkloadProfile } from '../../types/profile';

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

const outside = (v: Partial<OutsideAccess>) =>
  render(<NetworkTab dim={{ ...dim, outsideAccess: { state: 'none', ways: [], reason: '', pods: 1, reportedAt: new Date().toISOString(), ...v } }} />);

test('ways in name what opens the workload and where it leads', () => {
  outside({
    state: 'open',
    reason: 'Gateway net/old has no address yet',
    ways: [
      { kind: 'Gateway', name: 'HTTPRoute/web', through: 'net/edge', ports: ['TCP/443'], addresses: ['203.0.113.9'], hosts: ['shop.example.com'], scope: 'public', limited: false },
      { kind: 'LoadBalancer', name: 'Service/web', through: '', ports: ['TCP/80'], addresses: ['192.168.1.9'], hosts: [], scope: 'private', limited: true, more: 3 },
    ],
  });
  const list = within(screen.getByLabelText('Ways in from outside the cluster'));
  expect(list.getByText('HTTPRoute/web through net/edge')).toBeTruthy();
  expect(list.getByText('Internet address')).toBeTruthy();
  expect(list.getByText('shop.example.com 203.0.113.9 TCP/443')).toBeTruthy();
  expect(list.getByText('192.168.1.9 TCP/80 and 3 more')).toBeTruthy();
  expect(screen.getByText('There may be more: Gateway net/old has no address yet.')).toBeTruthy();
  expect(list.getByText('Private address, listed ranges only')).toBeTruthy();
});

test('no way in found is not shown as closed, and unknown says why', () => {
  outside({});
  expect(screen.getByText(/No way in was found\. Tunnels/)).toBeTruthy();
  cleanup();
  outside({ state: 'unknown', reason: 'not reported in the last hour' });
  expect(screen.getByText('Unknown: not reported in the last hour.')).toBeTruthy();
});

test('an older Broker that does not send it shows nothing', () => {
  show(null);
  expect(screen.queryByText('Access from outside')).toBeNull();
});

const seen = (v: Partial<DnsNames>) =>
  render(
    <NetworkTab
      dim={{
        ...dim,
        peers: [
          {
            direction: 'egress',
            protocol: 'TCP',
            port: 443,
            peer: { kind: 'external', namespace: null, workloadKind: null, workloadName: null, name: null, ip: '203.0.113.9' },
            names: ['api.example.com', 'www.example.com'],
            namesTotal: 4,
            flows: 1,
            firstSeen: applied.reportedAt,
            lastSeen: applied.reportedAt,
          },
        ],
        dnsNames: {
          mode: 'on',
          names: [{ name: 'api.example.com', addresses: ['203.0.113.9'], addressesTotal: 3, firstSeen: applied.reportedAt, lastSeen: applied.reportedAt }],
          namesTotal: 1,
          namesComplete: true,
          ...v,
        },
      }}
    />,
  );

test('an address outside has the names that led to it', () => {
  seen({});
  expect(screen.getByText('api.example.com, www.example.com and 2 more')).toBeTruthy();
  expect(within(screen.getByLabelText('Names and where they led')).getByText('203.0.113.9 and 2 more')).toBeTruthy();
  expect(screen.queryByText(/can be missing/)).toBeNull();
});

test('names that can be missing are said to be', () => {
  seen({ mode: 'unavailable', namesComplete: false, namesTotal: 60 });
  expect(screen.getByText(/cannot read DNS answers/)).toBeTruthy();
  expect(screen.getByText('Showing the latest 1 of 60 names.')).toBeTruthy();
  expect(screen.getByText(/more than kguardian could keep/)).toBeTruthy();
  cleanup();
  seen({ mode: null, names: [], namesTotal: 0 });
  expect(screen.getByText(/None of its nodes reported/)).toBeTruthy();
  expect(screen.getByText(/No names seen/)).toBeTruthy();
});

test('without the feature there is no list of names', () => {
  show(applied);
  expect(screen.queryByText('Names looked up')).toBeNull();
});
