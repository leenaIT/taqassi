import { describe, expect, it } from 'vitest';
import type { CaseAnalysisRun, CaseCodeScan, CodeScanFinding, SensitiveCodeFinding } from '../types/analysis';
import {
  latestCompletedAnalysisRuns,
  latestCompletedCodeScans,
  summarizeCodeSecurity,
} from './reportData';

function run(id: string, evidenceId: string, kind: CaseAnalysisRun['kind'], completedAt: string, status: CaseAnalysisRun['status'] = 'completed'): CaseAnalysisRun {
  return { id, evidenceId, kind, status, startedAt: completedAt, completedAt };
}

function codeScan(
  evidenceId: string,
  scannedAt: string,
  linkedFindings: CodeScanFinding[] = [],
  secretsFindings: SensitiveCodeFinding[] = [],
  status: CaseCodeScan['status'] = 'completed',
): CaseCodeScan {
  return {
    evidenceId,
    filename: `${evidenceId}.zip`,
    status,
    scannedAt,
    result: {
      status: 'ok',
      fileCount: 3,
      files: [],
      tools: {
        semgrep: { status: 'ok', message: '' },
        gitleaks: { status: 'ok', message: '' },
      },
      linked_findings: linkedFindings,
      secrets_findings: secretsFindings,
      disclaimer_ar: 'تنويه اختبار.',
    },
  };
}

describe('report data aggregation', () => {
  it('keeps only the latest completed analysis run per evidence and analysis type', () => {
    const latest = latestCompletedAnalysisRuns([
      run('old-log', 'ev-log', 'apache-log', '2026-11-21T10:00:00.000Z'),
      run('new-log', 'ev-log', 'apache-log', '2026-11-21T11:00:00.000Z'),
      run('failed-log', 'ev-log', 'apache-log', '2026-11-21T12:00:00.000Z', 'failed'),
      run('python', 'ev-python', 'python-static', '2026-11-21T10:30:00.000Z'),
    ]);

    expect(latest.map(({ id }) => id)).toEqual(['python', 'new-log']);
  });

  it('keeps the latest completed code scan per evidence and aggregates its real results', () => {
    const oldScan = codeScan('ev-code', '2026-11-21T10:00:00.000Z', [
      { cwe: 89, file: 'old.py', line: 1, nca_control: '1-6-3-1', reason_ar: 'قديم.' },
    ]);
    const latestScan = codeScan('ev-code', '2026-11-21T11:00:00.000Z', [
      { cwe: 89, file: 'current.py', line: 4, nca_control: '1-6-3-1', reason_ar: 'سبب 1.' },
      { cwe: 79, file: 'web.js', line: 8, nca_control: '1-6-3-1', reason_ar: 'سبب 2.' },
    ], [
      { rule_id: 'generic-api-key', file: 'settings.py', line: 12 },
    ]);
    const failedScan = codeScan('ev-code', '2026-11-21T12:00:00.000Z', [], [], 'failed');
    const otherScan = codeScan('ev-other', '2026-11-21T10:30:00.000Z', [
      { cwe: 22, file: 'route.py', line: 9, nca_control: '2-15', reason_ar: 'سبب 3.' },
    ]);

    const latest = latestCompletedCodeScans([oldScan, latestScan, failedScan, otherScan]);
    const summary = summarizeCodeSecurity(latest);

    expect(latest.map((scan) => scan.evidenceId)).toEqual(['ev-other', 'ev-code']);
    expect(latest.find((scan) => scan.evidenceId === 'ev-code')?.scannedAt).toBe('2026-11-21T11:00:00.000Z');
    expect(summary.findingCount).toBe(3);
    expect(summary.controlCount).toBe(2);
    expect(summary.secretCount).toBe(1);
    expect(summary.linkedFindings.some(({ finding }) => finding.file === 'old.py')).toBe(false);
    expect(summary.disclaimers).toEqual(['تنويه اختبار.']);
  });
});
