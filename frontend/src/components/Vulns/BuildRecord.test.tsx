// @vitest-environment jsdom
import { afterEach, expect, test } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { DigestRow } from './SupplyChainTab';
import type { DigestSignature } from '../../utils/signatures';

afterEach(cleanup);

const r: DigestSignature = {
  digest: `sha256:${'a'.repeat(64)}`,
  noSigner: false,
  imageRef: 'ghcr.io/example/app:1',
  repository: 'ghcr.io/example/app',
  state: 'unsigned',
  reason: null,
  checkedAt: null,
  signers: [],
  predicates: [],
  source: null,
  workloads: [],
};
const line = (build?: Parameters<typeof DigestRow>[0]['build']) => {
  render(<ul><DigestRow r={r} build={build} /></ul>);
  const text = screen.queryByTestId('build-record')?.textContent ?? null;
  cleanup();
  return text;
};

test('says who built the image and who signed for it, and never takes missing data for "none"', () => {
  const by = { builderId: 'https://github.com/example/app/build.yml', san: 'https://github.com/example/app/release.yml' };
  expect(line({ provenance: 'verified', builds: [by] })).toBe(`Built by ${by.builderId}, signed by ${by.san}`);
  expect(line({ provenance: 'none', builds: [] })).toBe('No signed build record in the registry.');
  expect(line({ provenance: 'invalid', builds: [] })).toContain('does not verify');
  expect(line({ provenance: 'unknown', builds: [] })).toContain('Not known');
  // An older Broker does not say.
  expect(line()).toBeNull();
  expect(line({})).toBeNull();
});
