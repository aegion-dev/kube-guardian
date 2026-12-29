// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { replayVulnApi } from '../fixtures/vulns';
import { ImagesView } from './ImagesView';

afterEach(cleanup);
const noop = () => {};

test('someone with some namespaces: no tab and no read for what has no namespace', async () => {
  const { api } = replayVulnApi();
  const coverage = vi.spyOn(api, 'getCatalogCoverage');
  const props = { namespace: 'payments', allNamespaces: true, onParamsChange: noop, onOpenWorkload: noop, onShowOnMap: noop, onAskAI: noop, api };
  const { unmount } = render(<ImagesView {...props} />);
  await screen.findAllByRole('tab');
  expect(screen.getAllByRole('tab').map((t) => t.textContent)).toEqual(expect.arrayContaining(['Nodes']));
  expect(coverage).toHaveBeenCalled();
  unmount();
  coverage.mockClear();
  render(<ImagesView {...props} limited tab="images" />);
  await screen.findAllByTestId('image-row');
  expect(screen.queryByRole('tab', { name: /Nodes|CI scans/ })).toBeNull();
  expect(coverage).not.toHaveBeenCalled();
});
