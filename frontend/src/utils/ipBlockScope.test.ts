import { describe, expect, it } from 'vitest';
import { EXTERNAL_SCOPE, ipBlockScope } from './ipBlockScope';

// The visual editor used to label every ipBlock "External (IP Block)" with
// the hint "External traffic outside the cluster", including node IPs of
// host-network peers and Service ClusterIPs, all of them inside the VPC.
// The comments are the Broker's (broker/src/netpol), whose goldens pin them.
describe('ipBlockScope', () => {
  it.each([
    ['host-network peer monitoring/node-exporter on node worker-1 — podSelector cannot match host traffic', 'Node IP (host-network peer)'],
    ['Service default/kubernetes has no selector — ipBlock 10.100.0.1 is its ClusterIP and will not match after DNAT', 'Cluster Service IP'],
    ['unattributed peer 10.244.12.199 — current holder started after this traffic was observed (2026-07-23T10:00:00)', 'Unattributed peer IP'],
  ])('%s', (comment, label) => {
    expect(ipBlockScope([comment])).toEqual({ label, hint: null });
  });

  it('keeps the external label and hint for a rule with no comment', () => {
    expect(ipBlockScope(undefined)).toBe(EXTERNAL_SCOPE);
    expect(ipBlockScope([])).toBe(EXTERNAL_SCOPE);
    expect(ipBlockScope(['some other note'])).toBe(EXTERNAL_SCOPE);
    expect(EXTERNAL_SCOPE).toEqual({ label: 'External (IP Block)', hint: 'External traffic outside the cluster' });
  });
});
