import type { ComplianceFramework, ComplianceResult } from '../types/compliance';

/** One CSV cell. Cluster data must not run as a formula in a spreadsheet. */
function cell(v: string): string {
  // eslint-disable-next-line no-control-regex -- strips control characters
  const s = v.replace(/[\u0000-\u001f\u007f]/g, ' ');
  const safe = /^[=+\-@]/.test(s) ? `'${s}` : s;
  return /[",]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

const HEAD = ['framework', 'control', 'title', 'control_status', 'namespace', 'kind', 'workload', 'check', 'result', 'evidence', 'checked_at', 'accepted_reason', 'accepted_by', 'accepted_until', 'treatment', 'mitigations', 'approved_by'];

/** The same rows as `kubectl kguardian compliance -o csv`: the controls not assessed, then one per control and workload check. */
export function complianceCsv(f: ComplianceFramework, results: ComplianceResult[]): string {
  const rows: string[][] = [HEAD];
  for (const g of f.notAssessed) rows.push([f.name, g.id, g.title, 'not assessed', '', '', '', '', '', g.reason, '', '', '', '', '', '', '']);
  for (const r of results) {
    for (const c of f.controls) {
      for (const x of r.results) {
        if (c.checks.includes(x.check)) rows.push([f.name, c.id, c.title, c.status, r.namespace, r.kind, r.name, x.check, x.status, x.evidence ?? '', r.computedAt ?? '', x.exception?.reason ?? '', x.exception?.owner ?? '', x.exception?.expires ?? '', x.exception?.treatment ?? '', x.exception?.mitigations ?? '', x.exception?.approvedBy ?? '']);
      }
    }
  }
  return rows.map((r) => r.map(cell).join(',')).join('\n') + '\n';
}
