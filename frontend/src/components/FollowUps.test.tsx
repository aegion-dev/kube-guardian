// @vitest-environment jsdom
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { FollowUpsView } from './FollowUpsView';
import { FollowUpLine } from './Profile/FollowUpLine';
import { NoFollowUps, type FollowUpsApi } from '../services/followUpsApi';
import { bareId, dueOf, fateOf, isClosed, safeLink, ticketName, today } from '../utils/followUps';
import type { FollowUp } from '../types/followUps';

afterEach(cleanup);

const day = (n: number) => today(Date.now() + n * 86_400_000);
const item = (o: Partial<FollowUp> = {}): FollowUp => ({
  id: 1, namespace: 'shop', kind: 'Deployment', name: 'web', findingId: 'rbac.x', title: 'Can read every Secret', severity: 'high', tier: 'P1', dimension: 'rbac',
  owner: 'Ann', due: day(20), ticketUrl: '', goneSince: null, goneChecked: false, doneAt: null, createdAt: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z', comments: 0, workloadGone: false, ...o,
});
const apiOf = (o: Partial<FollowUpsApi> = {}): FollowUpsApi => ({
  all: vi.fn(async () => ({ items: [], truncated: false })), of: vi.fn(async () => ({ items: [] })), entries: vi.fn(async () => []),
  set: vi.fn(async (_w, want) => item({ owner: want.owner, due: want.due ?? null, updatedAt: '2026-12-02T00:00:00Z' })),
  comment: vi.fn(async () => item({ comments: 1, updatedAt: '2026-12-03T00:00:00Z' })),
  ticket: vi.fn(async () => item({ ticketUrl: 'https://jira.example.com/browse/SEC-7' })), ...o,
});
const rows = async () => within(await screen.findByRole('table', { name: 'Follow-ups' })).getAllByRole('row').slice(1).map((r) => r.textContent);

test('says how a due date stands, and calls nothing late that is gone', () => {
  expect(dueOf(item({ due: null }))).toBeNull();
  expect(dueOf(item({ due: day(-1) }))).toMatchObject({ text: '1 day overdue', late: true });
  expect(dueOf(item({ due: day(-3) }))?.text).toBe('3 days overdue');
  expect(dueOf(item({ due: day(0) }))).toMatchObject({ text: 'Due today', late: false, soon: true });
  expect(dueOf(item({ due: day(-3), goneSince: '2026-12-01T00:00:00Z', goneChecked: true }))?.late).toBe(false);
  expect(dueOf(item({ due: day(-3), workloadGone: true }))?.late).toBe(false);
  expect(dueOf(item({ due: day(-3), doneAt: '2026-12-01T00:00:00Z' }))?.late).toBe(false);
  // Nobody could look: still open, and still late.
  expect(dueOf(item({ due: day(-3), goneSince: '2026-12-01T00:00:00Z' }))?.late).toBe(true);
});

test('names a ticket and links only to web addresses', () => {
  expect(ticketName('https://acme.atlassian.net/browse/SEC-12')).toBe('SEC-12');
  expect(ticketName('https://tickets.example.com/')).toBe('tickets.example.com');
  expect(safeLink('javascript:alert(1)')).toBeUndefined();
  expect(safeLink('https://x.example')).toBe('https://x.example');
});

test('lists what is still there first and finds the overdue and the gone', async () => {
  const open = vi.fn();
  render(<FollowUpsView onOpenWorkload={open} api={apiOf({ all: async () => ({ truncated: false, items: [
    item(), item({ id: 2, title: 'Runs as root', owner: 'Bea', due: day(-2) }), item({ id: 3, title: 'Old thing', goneSince: '2026-12-20T09:00:00Z', goneChecked: true }), item({ id: 4, title: 'Lost thing', workloadGone: true }),
  ] }) })} />);
  expect(await rows()).toHaveLength(2);
  fireEvent.click(screen.getAllByRole('button', { name: 'web' })[0]);
  expect(open).toHaveBeenCalledWith('shop', 'Deployment', 'web');
  fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'late' } });
  expect(await rows()).toEqual([expect.stringContaining('2 days overdue')]);
  fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'closed' } });
  const gone = await rows();
  expect(gone[0]).toMatch(/No longer found since .*2026/);
  expect(gone[1]).toContain('No pod of this workload ran in the last week');
  fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'open' } });
  fireEvent.change(screen.getByLabelText('Owner'), { target: { value: 'Bea' } });
  expect(await rows()).toEqual([expect.stringContaining('Runs as root')]);
});

test('says why the list is not there', async () => {
  const { unmount } = render(<FollowUpsView onOpenWorkload={() => {}} api={apiOf({ all: async () => { throw new NoFollowUps('This Broker does not have follow-ups yet. Upgrade it.'); } })} />);
  await screen.findByText(/does not have follow-ups yet/);
  unmount();
  render(<FollowUpsView onOpenWorkload={() => {}} api={apiOf({ all: async () => { throw new Error('Could not reach the Broker.'); } })} />);
  await screen.findByText(/Could not reach/);
  expect(screen.queryByText(/No follow-ups yet/)).toBeNull();
});

const line = (o: { followUp?: FollowUp; mayWrite?: boolean; api?: FollowUpsApi; onChange?: (f: FollowUp) => void }) => (
  <FollowUpLine workload={{ ns: 'shop', kind: 'Deployment', name: 'web' }} finding={{ id: 'rbac.x', title: 'Can read every Secret' }} followUp={o.followUp} mayWrite={o.mayWrite ?? true} api={o.api ?? apiOf()} onChange={o.onChange ?? (() => {})} />
);

test('offers nothing to someone who may not write, but shows what others wrote', async () => {
  const { container, rerender } = render(line({ mayWrite: false }));
  expect(container.textContent).toBe('');
  const api = apiOf({ entries: async () => [{ id: 1, at: '2026-12-01T00:00:00Z', author: 'Ann', kind: 'comment', body: '<b>waiting for a patch</b>' }] });
  rerender(line({ mayWrite: false, followUp: item({ comments: 1 }), api }));
  expect(container.textContent).toContain('Owner: Ann');
  fireEvent.click(screen.getByRole('button', { name: /Details/ }));
  await screen.findByText('<b>waiting for a patch</b>');
  expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
  expect(screen.queryByLabelText('Comment')).toBeNull();
});

test('saves an owner and a date, and keeps a comment that failed to save', async () => {
  const onChange = vi.fn();
  const api = apiOf({ comment: vi.fn(async () => { throw new Error('No answer. It may have been saved all the same: reload before you try again.'); }) });
  render(line({ api, onChange }));
  fireEvent.click(screen.getByRole('button', { name: 'Follow up: Can read every Secret' }));
  expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText('Owner'), { target: { value: ' Ann ' } });
  fireEvent.change(screen.getByLabelText('Due'), { target: { value: '2027-02-01' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(onChange).toHaveBeenCalled());
  expect(api.set).toHaveBeenCalledWith({ ns: 'shop', kind: 'Deployment', name: 'web' }, { findingId: 'rbac.x', owner: 'Ann', due: '2027-02-01' });
  fireEvent.change(screen.getByLabelText('Comment'), { target: { value: 'asked the vendor' } });
  fireEvent.click(screen.getByRole('button', { name: 'Add comment' }));
  await screen.findByRole('alert');
  expect((screen.getByLabelText('Comment') as HTMLTextAreaElement).value).toBe('asked the vendor');
});

test('says what became of a finding, and no more than is known', () => {
  const gone = '2026-12-20T09:00:00Z';
  expect(fateOf(item())).toBe('');
  expect(fateOf(item({ goneSince: gone }))).toMatch(/could not be checked again/);
  expect(fateOf(item({ goneSince: gone, goneChecked: true }))).toMatch(/^No longer found since/);
  expect(fateOf(item({ doneAt: gone }))).toBe('Marked as done, still found');
  expect([item(), item({ goneSince: gone }), item({ doneAt: gone })].map(isClosed)).toEqual([false, false, false]);
  expect([item({ goneSince: gone, goneChecked: true }), item({ goneSince: gone, doneAt: gone }), item({ workloadGone: true })].map(isClosed)).toEqual([true, true, true]);
  expect(bareId('images.vulnerabilitiesP0/web@sha256:abc')).toBe('images.vulnerabilitiesP0/web');
});

test('keeps what someone else saved in the meantime', async () => {
  const api = apiOf();
  const { rerender } = render(line({ api, followUp: item({ owner: '', due: null }) }));
  fireEvent.click(screen.getByRole('button', { name: /Details/ }));
  fireEvent.change(screen.getByLabelText('Due'), { target: { value: '2027-02-01' } });
  rerender(line({ api, followUp: item({ owner: 'Bob', due: null, updatedAt: '2026-12-02T00:00:00Z' }) }));
  expect((screen.getByLabelText('Owner') as HTMLInputElement).value).toBe('Bob');
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(api.set).toHaveBeenCalledWith(expect.anything(), { findingId: 'rbac.x', due: '2027-02-01' }));
});

test('opens the comments of a closed one from the list, and marks one as done', async () => {
  const api = apiOf({
    all: async () => ({ truncated: false, items: [item({ goneSince: '2026-12-20T09:00:00Z', goneChecked: true, comments: 1 }), item({ id: 2, title: 'Runs as root' })] }),
    entries: async () => [{ id: 1, at: '2026-12-01T00:00:00Z', author: 'Ann', kind: 'comment', body: 'fixed in 1.4' }],
    set: vi.fn(async () => item({ id: 2, title: 'Runs as root', doneAt: '2026-12-21T00:00:00Z' })),
  });
  render(<FollowUpsView onOpenWorkload={() => {}} api={api} mayWrite={() => true} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Details: Runs as root, web' }));
  fireEvent.click(screen.getByRole('button', { name: 'Mark as done' }));
  await screen.findByText('Marked as done, still found');
  expect(api.set).toHaveBeenCalledWith({ ns: 'shop', kind: 'Deployment', name: 'web' }, { findingId: 'rbac.x', done: true });
  fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'closed' } });
  fireEvent.click(screen.getByRole('button', { name: 'Details: Can read every Secret, web' }));
  await screen.findByText('fixed in 1.4');
});

test('typing that was undone does not write over what someone else saved', () => {
  const api = apiOf();
  const { rerender } = render(line({ api, followUp: item({ owner: 'Bob', due: null }) }));
  fireEvent.click(screen.getByRole('button', { name: /Details/ }));
  fireEvent.change(screen.getByLabelText('Owner'), { target: { value: 'Bobb' } });
  fireEvent.change(screen.getByLabelText('Owner'), { target: { value: 'Bob' } });
  rerender(line({ api, followUp: item({ owner: 'Carol', due: null }) }));
  expect((screen.getByLabelText('Owner') as HTMLInputElement).value).toBe('Carol');
  expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true);
});

test('a comment that is being written survives marking the finding as done', async () => {
  const gone = item({ goneSince: '2026-12-20T09:00:00Z' });
  const api = apiOf({ all: async () => ({ truncated: false, items: [gone] }), set: vi.fn(async () => ({ ...gone, doneAt: '2026-12-21T00:00:00Z' })) });
  render(<FollowUpsView onOpenWorkload={() => {}} api={api} mayWrite={() => true} />);
  fireEvent.click(await screen.findByRole('button', { name: /^Details/ }));
  fireEvent.change(screen.getByLabelText('Comment'), { target: { value: 'half a thought' } });
  fireEvent.click(screen.getByRole('button', { name: 'Mark as done' }));
  await screen.findByRole('button', { name: 'Open again' });
  expect((screen.getByLabelText('Comment') as HTMLTextAreaElement).value).toBe('half a thought');
});

test('creates a ticket where there is none, and shows what Jira said', async () => {
  const api = apiOf();
  const none = item({ ticketUrl: '' });
  const onChange = vi.fn();
  const props = { workload: { ns: 'shop', kind: 'Deployment', name: 'web' }, finding: { id: 'rbac.x', title: 'T' }, mayWrite: true, api, onChange };
  const { rerender } = render(<FollowUpLine {...props} followUp={none} tickets />);
  fireEvent.click(screen.getByRole('button', { name: /Details/ }));
  fireEvent.click(screen.getByRole('button', { name: 'Create Jira ticket' }));
  await waitFor(() => expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ ticketUrl: 'https://jira.example.com/browse/SEC-7' })));
  expect(api.ticket).toHaveBeenCalledWith({ ns: 'shop', kind: 'Deployment', name: 'web' }, 'rbac.x');
  // It has one, or none can be created: no button.
  rerender(<FollowUpLine {...props} followUp={item({ ticketUrl: 'https://jira.example.com/browse/SEC-7' })} tickets />);
  expect(screen.queryByRole('button', { name: 'Create Jira ticket' })).toBeNull();
  rerender(<FollowUpLine {...props} followUp={none} />);
  expect(screen.queryByRole('button', { name: 'Create Jira ticket' })).toBeNull();
  const no = apiOf({ ticket: vi.fn(async () => { throw new Error('Jira answered 400. Specify a valid issue type'); }) });
  rerender(<FollowUpLine {...props} api={no} followUp={none} tickets />);
  fireEvent.click(screen.getByRole('button', { name: 'Create Jira ticket' }));
  expect((await screen.findByRole('alert')).textContent).toContain('valid issue type');
});
