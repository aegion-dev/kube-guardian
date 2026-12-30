// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';
import type { MadeRole, RoleList } from '../types/roles';
import { RolesView } from './RolesView';

vi.mock('../contexts/ClusterContext', () => ({ useCluster: () => ({ clusters: [{ id: 'primary', name: 'Production' }, { id: 'staging', name: 'Staging' }] }) }));
afterEach(cleanup);
const made = (o: Partial<MadeRole> = {}): MadeRole => ({ id: 7, name: 'Pay', role: { name: 'Pay', groups: ['pay team'], clusters: ['staging'], namespaces: ['pay'] }, changedBy: 'ann', changedAt: '2026-12-30T00:00:00Z', ...o });
const show = (o: Partial<RoleList> = {}, save = vi.fn(async () => {})) => {
  const api = { list: vi.fn(async (): Promise<RoleList> => ({ fixed: [{ name: 'Admins', groups: ['admin'], clusters: ['*'], editRoles: true }], items: [made()], history: [], can: { accessLog: false, apiKeys: true, followUps: true }, ...o })), save, remove: vi.fn(async () => {}) };
  render(<RolesView api={api} />);
  return api;
};
const row = async (table: string, n: number) => within(await screen.findByRole('table', { name: table })).getAllByRole('row')[n];

test('the chart\'s roles are shown and cannot be changed, one that no longer fits says so', async () => {
  show({ items: [made({ problem: 'there is no cluster "lab"' })] });
  const chart = await row("From the chart's values", 1);
  expect(chart.textContent).toContain('Group adminAll clustersAll namespacesEdit roles');
  expect(within(chart).queryByRole('button')).toBeNull();
  expect((await row('Made here', 1)).textContent).toContain('Gives nobody anything: there is no cluster "lab"Group pay teamStagingpayLook only');
});

test('a new role is sent as it was set', async () => {
  const api = show();
  fireEvent.click(await screen.findByRole('button', { name: 'New role' }));
  fireEvent.change(screen.getByLabelText('Name'), { target: { value: ' Shop ' } });
  fireEvent.change(screen.getByLabelText(/^Groups/), { target: { value: 'shop team\n CN=ops,OU=Groups \n' } });
  fireEvent.click(screen.getByLabelText('Staging'));
  fireEvent.click(screen.getByLabelText('Make and revoke API keys'));
  expect((screen.getByLabelText(/^Read the access log/) as HTMLInputElement).disabled).toBe(true);
  fireEvent.click(screen.getByRole('button', { name: 'Create role' }));
  await waitFor(() => expect(api.save).toHaveBeenCalledWith({ name: 'Shop', groups: ['shop team', 'CN=ops,OU=Groups'], clusters: ['primary', 'staging'], apiKeys: true }, undefined));
  expect((await screen.findByRole('status')).textContent).toContain('Saved Shop');
});

test('a change names the one it saw, and what is refused keeps the form', async () => {
  const api = show({}, vi.fn(async () => { throw new Error('somebody else changed this role'); }));
  fireEvent.click(await screen.findByRole('button', { name: 'Change Pay' }));
  expect((screen.getByLabelText('Name') as HTMLInputElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText('Only these namespaces'), { target: { value: 'pay, pay-jobs' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(api.save).toHaveBeenCalledWith({ name: 'Pay', groups: ['pay team'], clusters: ['staging'], namespaces: ['pay', 'pay-jobs'] }, 7));
  expect((await screen.findByRole('alert')).textContent).toBe('somebody else changed this role');
  expect((screen.getByLabelText('Only these namespaces') as HTMLInputElement).value).toBe('pay, pay-jobs');
});

test('a cluster that is gone can be taken out of a role', async () => {
  const api = show({ items: [made({ role: { name: 'Pay', groups: ['CN=pay,OU=Groups'], clusters: ['staging', 'lab'] } })] });
  fireEvent.click(await screen.findByRole('button', { name: 'Change Pay' }));
  fireEvent.click(screen.getByLabelText(/^lab/));
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(api.save).toHaveBeenCalledWith({ name: 'Pay', groups: ['CN=pay,OU=Groups'], clusters: ['staging'] }, 7));
});

test('removing asks first', async () => {
  const api = show();
  fireEvent.click(await screen.findByRole('button', { name: 'Remove Pay…' }));
  expect(api.remove).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Remove Pay' }));
  await waitFor(() => expect(api.remove).toHaveBeenCalledWith('Pay', 7));
});
