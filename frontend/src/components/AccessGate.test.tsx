// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { AccessProvider, useAccess } from '../contexts/AccessContext';
import { AccessGate } from './AccessGate';

function Shown() {
  const a = useAccess();
  return <p>the app {a.state === 'on' ? String(a.assistant) : a.state}</p>;
}
const open = (answer: () => Promise<Response>) => {
  vi.stubGlobal('fetch', vi.fn(answer));
  render(<AccessProvider><AccessGate><Shown /></AccessGate></AccessProvider>);
};
const json = (body: unknown, status = 200) => async () => new Response(JSON.stringify(body), { status });

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe('AccessGate', () => {
  it('shows the app when no roles are set up, on an older server too', async () => {
    for (const answer of [json({ enabled: false }), async () => new Response('<html>'), json('', 404)]) {
      open(answer);
      expect(await screen.findByText('the app off')).toBeTruthy();
      cleanup();
    }
  });
  it('shows the app to someone with a role, and what the role allows', async () => {
    open(json({ enabled: true, signedIn: true, user: 'a@b.c', roles: ['Ops'], assistant: false }));
    expect(await screen.findByText('the app false')).toBeTruthy();
  });
  it('says so to someone without a role, and who they are', async () => {
    open(json({ enabled: true, signedIn: true, user: 'a@b.c', roles: [], assistant: false }));
    expect(await screen.findByText('You have no role in kguardian')).toBeTruthy();
    expect(screen.getByText('a@b.c')).toBeTruthy();
    expect(screen.queryByText(/the app/)).toBeNull();
  });
  it('says so to someone who is not signed in', async () => {
    open(json({ enabled: true, signedIn: false, roles: [], assistant: false }));
    expect(await screen.findByText('You are not signed in')).toBeTruthy();
  });
  it('follows a role that changes while the page is open, and keeps it through a failure', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const role = (assistant: boolean) => json({ enabled: true, signedIn: true, roles: ['Ops'], assistant });
      let now = role(true);
      open(() => now());
      expect(await screen.findByText('the app true')).toBeTruthy();
      for (const answer of [json('', 503), async () => new Response('<html>sign in</html>')]) {
        now = answer;
        await vi.advanceTimersByTimeAsync(61_000);
        expect(screen.getByText('the app true')).toBeTruthy();
      }
      now = role(false);
      await vi.advanceTimersByTimeAsync(61_000);
      expect(await screen.findByText('the app false')).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
  it('does not take a failed check for no roles', async () => {
    for (const answer of [json('', 503), json('', 401), json('', 502), async () => { throw new Error('offline'); }]) {
      open(answer);
      await waitFor(() => expect(screen.getByText('Could not check who you are')).toBeTruthy());
      expect(screen.queryByText(/the app/)).toBeNull();
      cleanup();
    }
  });
});
