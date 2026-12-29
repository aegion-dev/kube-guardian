import type { ReactNode } from 'react';
import { useAccess } from '../contexts/AccessContext';

/** In place of the app for someone whom the server would refuse everything. */
export function AccessGate({ children }: { children: ReactNode }) {
  const access = useAccess();
  if (access.state === 'loading') return null;
  if (access.state === 'off' || (access.state === 'on' && access.signedIn && access.roles.length > 0)) return children;
  const [title, text] =
    access.state === 'unknown'
      ? ['Could not check who you are', 'kguardian or its sign-in service did not answer, so nothing is shown. Try again in a moment.']
      : access.signedIn
        ? ['You have no role in kguardian', 'You are signed in, but none of the roles set up here include you. Ask whoever runs kguardian to add you or one of your groups.']
        : ['You are not signed in', 'This kguardian only shows data to people it knows. Open it at the address that asks you to sign in.'];
  return (
    <main className="flex h-screen items-center justify-center bg-hubble-darker p-6">
      <div className="max-w-md space-y-3 rounded-lg border border-hubble-border bg-hubble-card p-5 text-sm">
        <h1 className="font-semibold text-primary">{title}</h1>
        <p className="text-secondary">{text}</p>
        {access.state === 'on' && access.user && (
          <p className="text-tertiary">Signed in as <span className="[overflow-wrap:anywhere]">{access.user}</span>. <a className="text-accent-fg hover:underline" href="/oauth2/sign_out">Sign out</a></p>
        )}
        {access.state === 'unknown' && (
          <button type="button" onClick={() => window.location.reload()} className="text-accent-fg hover:underline">Try again</button>
        )}
      </div>
    </main>
  );
}
