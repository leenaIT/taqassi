import type { CaseAnalysisRun, CaseCodeScan } from '../types/analysis';

export interface LinkedCodeFindingEntry {
  scan: CaseCodeScan;
  finding: NonNullable<CaseCodeScan['result']>['linked_findings'][number];
}

export interface SecretCodeFindingEntry {
  scan: CaseCodeScan;
  finding: NonNullable<CaseCodeScan['result']>['secrets_findings'][number];
}

export interface CodeSecuritySummary {
  scans: CaseCodeScan[];
  linkedFindings: LinkedCodeFindingEntry[];
  secretFindings: SecretCodeFindingEntry[];
  findingCount: number;
  controlCount: number;
  secretCount: number;
  disclaimers: string[];
}

function timestamp(value?: string): number {
  const parsed = value ? new Date(value).getTime() : Number.NaN;
  return Number.isFinite(parsed) ? parsed : 0;
}

export function latestCompletedAnalysisRuns(runs: CaseAnalysisRun[] = []): CaseAnalysisRun[] {
  const latest = new Map<string, CaseAnalysisRun>();
  for (const run of runs) {
    if (run.status !== 'completed') continue;
    const key = `${run.evidenceId}:${run.kind}`;
    const current = latest.get(key);
    if (!current || timestamp(run.completedAt ?? run.startedAt) >= timestamp(current.completedAt ?? current.startedAt)) {
      latest.set(key, run);
    }
  }
  return [...latest.values()].sort((left, right) =>
    timestamp(left.completedAt ?? left.startedAt) - timestamp(right.completedAt ?? right.startedAt));
}

export function latestCompletedCodeScans(scans: CaseCodeScan[] = []): CaseCodeScan[] {
  const latest = new Map<string, CaseCodeScan>();
  for (const scan of scans) {
    if (!scan.result || scan.status === 'failed') continue;
    const current = latest.get(scan.evidenceId);
    if (!current || timestamp(scan.scannedAt) >= timestamp(current.scannedAt)) {
      latest.set(scan.evidenceId, scan);
    }
  }
  return [...latest.values()].sort((left, right) => timestamp(left.scannedAt) - timestamp(right.scannedAt));
}

export function summarizeCodeSecurity(scans: CaseCodeScan[]): CodeSecuritySummary {
  const linkedFindings: LinkedCodeFindingEntry[] = [];
  const secretFindings: SecretCodeFindingEntry[] = [];
  const controls = new Set<string>();
  const disclaimers = new Set<string>();

  for (const scan of scans) {
    if (!scan.result) continue;
    for (const finding of scan.result.linked_findings) {
      linkedFindings.push({ scan, finding });
      controls.add(finding.nca_control);
    }
    for (const finding of scan.result.secrets_findings) {
      secretFindings.push({ scan, finding });
    }
    if (scan.result.disclaimer_ar.trim()) disclaimers.add(scan.result.disclaimer_ar.trim());
  }

  return {
    scans,
    linkedFindings,
    secretFindings,
    findingCount: linkedFindings.length,
    controlCount: controls.size,
    secretCount: secretFindings.length,
    disclaimers: [...disclaimers],
  };
}
