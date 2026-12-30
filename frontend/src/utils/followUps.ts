import type { FollowUp } from '../types/followUps';

const DAY = 86_400_000;

/** Today as the person's calendar has it, as `2027-01-10`. */
export function today(now: number = Date.now()): string {
  const d = new Date(now);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

export const dayOf = (iso: string): string =>
  new Date(`${iso}T00:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

/** While a container runs two images, a finding has the image in its id. To people it is one (follow_ups.rs, `bare`). */
export const bareId = (findingId: string): string => findingId.split('@sha256:')[0];

/** Nothing is left to do, as far as anyone can tell. One that is done but still found is not closed. */
export const isClosed = (f: Pick<FollowUp, 'goneSince' | 'goneChecked' | 'doneAt' | 'workloadGone'>): boolean =>
  f.workloadGone || (f.goneSince !== null && (f.goneChecked || f.doneAt !== null));

/** What became of the finding, when it is not simply there. */
export function fateOf(f: Pick<FollowUp, 'goneSince' | 'goneChecked' | 'doneAt' | 'workloadGone'>): string {
  const since = f.goneSince && new Date(f.goneSince).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
  const done = f.doneAt ? 'Marked as done. ' : '';
  if (f.workloadGone) return `${done}No pod of this workload ran in the last week`;
  if (since && f.goneChecked) return `${done}No longer found since ${since}`;
  if (since) return `${done}Not in the profile since ${since}, but it could not be checked again`;
  return f.doneAt ? 'Marked as done, still found' : '';
}

/** How a due date stands. What is closed or done is not late. */
export function dueOf(f: Pick<FollowUp, 'due' | 'goneSince' | 'goneChecked' | 'doneAt' | 'workloadGone'>, now: number = Date.now()): { text: string; late: boolean; soon: boolean } | null {
  if (!f.due) return null;
  const days = Math.round((Date.parse(`${f.due}T00:00:00Z`) - Date.parse(`${today(now)}T00:00:00Z`)) / DAY);
  const open = !isClosed(f) && !f.doneAt;
  if (days < 0 && open) return { text: `${-days} day${days === -1 ? '' : 's'} overdue`, late: true, soon: false };
  if (days === 0 && open) return { text: 'Due today', late: false, soon: true };
  return { text: `Due ${dayOf(f.due)}`, late: false, soon: open && days > 0 && days <= 7 };
}

/** What people call a ticket: the last part of its address. */
export function ticketName(url: string): string {
  try {
    const u = new URL(url);
    return u.pathname.split('/').filter(Boolean).pop() || u.host;
  } catch {
    return url;
  }
}

/** Only what a link may point to; the Broker checks it as well. */
export const safeLink = (url: string): string | undefined => (/^https?:\/\//i.test(url) ? url : undefined);
