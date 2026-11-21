import { describe, expect, it } from 'vitest';
import type { EvidenceKind, Finding } from '../types/analysis';
import {
  buildReportSummary,
  classifyLimitations,
  getSuccessfulLoginLines,
  groupSuspiciousSources,
  sortFindingsBySeverity,
  summarizeRecommendations,
} from './reportSummary';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'ev-1-LOG-002-1',
    evidenceId: 'ev-1',
    ruleId: 'LOG-002',
    title: 'طلب إلى مسار حساس: /.env',
    severity: 'medium',
    interpretation: 'طلب تدريبي.',
    evidence: { sourceIp: '203.0.113.8', lineNumbers: [1] },
    recommendation: 'راجع إعدادات الوصول.',
    ...overrides,
  };
}

describe('report summary', () => {
  it('groups findings by source IP, removes duplicate behaviors, and sorts by severity then count', () => {
    const findings = [
      finding({ id: '1', title: 'طلب إلى مسار حساس: /.env' }),
      finding({ id: '2', title: 'طلب إلى مسار حساس: /.env', severity: 'high' }),
      finding({ id: '3', evidence: { sourceIp: '203.0.113.9' }, severity: 'high', title: 'دخول ناجح' }),
      finding({ id: '4', evidence: { sourceIp: '203.0.113.9' }, severity: 'medium', title: 'نمط حقن' }),
      finding({ id: '5', evidence: { sourceIp: '203.0.113.9' }, severity: 'medium', title: 'نمط حقن آخر' }),
      finding({ id: '6', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
      finding({ id: '7', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
      finding({ id: '8', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
      finding({ id: '9', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
    ];

    expect(groupSuspiciousSources(findings)).toEqual([
      {
        sourceIp: '203.0.113.9',
        behaviors: ['دخول ناجح', 'نمط حقن', 'نمط حقن آخر'],
        severity: 'high',
        findingCount: 3,
      },
      {
        sourceIp: '203.0.113.8',
        behaviors: ['طلب إلى مسار حساس: /.env'],
        severity: 'high',
        findingCount: 2,
      },
      {
        sourceIp: '203.0.113.10',
        behaviors: ['مؤشر متوسط'],
        severity: 'medium',
        findingCount: 4,
      },
    ]);
  });

  it('keeps one recommendation per unique rule and recommendation text', () => {
    const findings = [
      finding({ ruleId: 'LOG-002', recommendation: 'راجع الإعدادات.' }),
      finding({ id: '2', ruleId: 'LOG-002', title: 'طلب إلى مسار حساس: /admin', recommendation: 'راجع الإعدادات.' }),
      finding({ id: '3', ruleId: 'LOG-002', title: 'طلب إلى مسار حساس: /admin', recommendation: 'تحقق من السجل.' }),
      finding({ id: '4', ruleId: 'LOG-004', title: 'دخول ناجح', recommendation: 'راجع الإعدادات.' }),
    ];

    expect(summarizeRecommendations(findings)).toEqual([
      { ruleId: 'LOG-002', title: 'طلب إلى مسار حساس', recommendation: 'راجع الإعدادات.', count: 2 },
      { ruleId: 'LOG-002', title: 'طلب إلى مسار حساس', recommendation: 'تحقق من السجل.', count: 1 },
      { ruleId: 'LOG-004', title: 'دخول ناجح', recommendation: 'راجع الإعدادات.', count: 1 },
    ]);
  });

  it('sorts findings by high, medium, then low while preserving ties', () => {
    const findings = [
      finding({ id: 'medium-1', severity: 'medium' }),
      finding({ id: 'low', severity: 'low' }),
      finding({ id: 'high-1', severity: 'high' }),
      finding({ id: 'high-2', severity: 'high' }),
    ];
    expect(sortFindingsBySeverity(findings).map(({ id }) => id)).toEqual([
      'high-1', 'high-2', 'medium-1', 'low',
    ]);
  });

  it('includes only limitations for evidence types present in the case', () => {
    const limitations = [
      'حد عام للفحص.',
      'تحليل السجلات يدعم Apache فقط.',
      'فحص Python ساكن.',
      'استخراج EXIF محدود.',
    ];
    const report = classifyLimitations(limitations, ['python', 'image']);
    expect(report).toEqual({
      general: ['حد عام للفحص.'],
      byEvidenceType: {
        image: ['استخراج EXIF محدود.'],
        log: [],
        python: ['فحص Python ساكن.'],
        other: [],
      },
    });

    const evidenceKinds: EvidenceKind[] = ['log'];
    expect(classifyLimitations(limitations, evidenceKinds).byEvidenceType.log)
      .toEqual(['تحليل السجلات يدعم Apache فقط.']);
  });

  it('detects the actual successful-login line in LOG-004 findings', () => {
    const findings = [
      finding({
        ruleId: 'LOG-004',
        interpretation: 'سطر الدخول الناجح 113 وسطر الطلب اللاحق 114.',
      }),
      finding({
        id: 'second',
        ruleId: 'LOG-004',
        interpretation: 'سطر الدخول الناجح 207 وسطر الطلب اللاحق 208.',
      }),
      finding({ id: 'other-rule', ruleId: 'LOG-001', interpretation: 'سطر الدخول الناجح 999.' }),
    ];
    expect(getSuccessfulLoginLines(findings)).toEqual([113, 207]);
  });

  it('builds severity counts from the actual findings', () => {
    const findings = [
      finding({ severity: 'high' }),
      finding({ id: '2', severity: 'medium' }),
      finding({ id: '3', severity: 'low' }),
    ];
    const summary = buildReportSummary({
      findings,
      evidence: [{ kind: 'log' }],
      limitations: [],
    });
    expect(summary.severityCounts).toEqual({ high: 1, medium: 1, low: 1 });
  });
});
