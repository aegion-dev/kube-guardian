import { FilePen } from 'lucide-react';
import type { ProfileFileChanges } from '../../types/profile';
import { formatAgo } from '../../utils/posture';
import { asUtc } from '../../utils/vulnView';
import { Panel } from './parts';

const MODE_TEXT: Record<string, string> = {
  on: 'Changes to programs, logins, certificates and start-up files are reported. Nothing is refused.',
  writesOnly: 'At least one of its nodes only shows files being written or made. Files that are deleted, moved, linked or given other permissions there are not reported.',
  unavailable: 'File changes are on for this workload, but at least one of its nodes cannot watch them. Nothing is reported there.',
};

const CHANGE_TEXT: Record<string, string> = {
  write: 'Opened for writing',
  create: 'New',
  replace: 'Replaced',
  delete: 'Deleted',
  rename: 'Moved away',
  permissions: 'Mode or owner',
  link: 'Second name',
};

const KIND_TEXT: Record<string, string> = {
  programs: 'program or library',
  logins: 'decides who may log in',
  trust: 'decides what is trusted, or where names lead',
  startup: 'runs by itself',
  other: 'on your own list, or a folder that watched files are in',
};

/** Changes its containers made to watched files (contract 2.12). Null when it was never watched. */
export function FileChangesPanel({ files }: { files: ProfileFileChanges | null | undefined }) {
  if (!files) return null;
  const more = files.changesTotal - files.changes.length;
  return (
    <Panel icon={FilePen} title="File changes" hint="Files that should stay as the image has them; never sets posture">
      <div className="px-4 py-3 space-y-3 text-xs">
        <p className="text-secondary" data-testid="file-changes-mode" data-mode={files.mode ?? 'none'}>
          {files.mode ? (MODE_TEXT[files.mode] ?? files.mode) : 'No node has reported in the last 15 minutes, so it is not known whether the workload is watched now.'}
        </p>
        {files.changes.length === 0 ? (
          files.mode === 'on' && files.changesComplete && <p className="text-tertiary">None so far.</p>
        ) : (
          <ul className="space-y-2" aria-label="Changes to watched files">
            {files.changes.map((c) => (
              <li key={`${c.container}/${c.path}/${c.change}`} className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-md border border-hubble-border px-1.5 py-px text-[11px] font-medium text-secondary">{CHANGE_TEXT[c.change] ?? c.change}</span>
                  <span className="font-mono text-primary [overflow-wrap:anywhere]">{c.path}</span>
                  {c.container && <span className="text-tertiary">container <span className="font-mono">{c.container}</span></span>}
                </div>
                <p className="text-[11px] text-tertiary">
                  {KIND_TEXT[c.kind] ?? c.kind}, by <span className="font-mono [overflow-wrap:anywhere]">{c.process || 'an unknown process'}</span>, {c.count === 1 ? 'once' : `at least ${c.count.toLocaleString('en-US')} times`}, last {formatAgo(asUtc(c.lastSeen))}
                </p>
              </li>
            ))}
          </ul>
        )}
        {(more > 0 || !files.changesComplete) && (
          <p className="text-[11px] text-tertiary" data-testid="file-changes-more">
            {more > 0 && `${more} more not listed. `}
            {!files.changesComplete && 'There were more than kguardian keeps, or reports were lost.'}
          </p>
        )}
      </div>
    </Panel>
  );
}
