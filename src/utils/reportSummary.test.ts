import { describe, expect, it } from 'vitest';
import type { EvidenceKind, Finding } from '../types/analysis';
import {
  buildReportSummary,
  classifyLimitations,
  getSuccessfulLoginLines,
  groupSuspiciousSources,
  groupSourceTimelines,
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
      finding({ id: '2', title: 'طلب إلى مسار حساس: /admin', severity: 'high' }),
      finding({ id: '2a', title: 'طلب إلى مسار حساس: /.git', severity: 'medium' }),
      finding({ id: '2b', title: 'طلب إلى مسار حساس: /backup.zip', severity: 'medium' }),
      finding({
        id: 'ev-LOG-004-4-login-57',
        ruleId: 'LOG-004',
        evidence: { sourceIp: '203.0.113.9' },
        severity: 'high',
        title: 'دخول ناجح',
      }),
      finding({
        id: 'ev-LOG-005-5-SQLi',
        ruleId: 'LOG-005',
        evidence: { sourceIp: '203.0.113.9' },
        severity: 'medium',
        title: 'نمط حقن في الرابط',
        interpretation: 'رُصد نمط SQLi في الطلب.',
      }),
      finding({
        id: 'ev-LOG-005-6-Path%20traversal',
        ruleId: 'LOG-005',
        evidence: { sourceIp: '203.0.113.9' },
        severity: 'medium',
        title: 'نمط حقن في الرابط',
        interpretation: 'رُصد نمط Path traversal في الطلب.',
      }),
      finding({
        id: 'ev-LOG-005-7-XSS',
        ruleId: 'LOG-005',
        evidence: { sourceIp: '203.0.113.9' },
        severity: 'medium',
        title: 'نمط حقن في الرابط',
        interpretation: 'رُصد نمط XSS في الطلب.',
      }),
      finding({ id: '6', ruleId: 'LOG-003', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
      finding({ id: '7', ruleId: 'LOG-003', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
      finding({ id: '8', ruleId: 'LOG-003', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
      finding({ id: '9', ruleId: 'LOG-003', evidence: { sourceIp: '203.0.113.10' }, severity: 'medium', title: 'مؤشر متوسط' }),
    ];

    expect(groupSuspiciousSources(findings)).toEqual([
      {
        sourceIp: '203.0.113.8',
        behaviors: ['مسارات حساسة (4)'],
        severity: 'high',
        findingCount: 4,
      },
      {
        sourceIp: '203.0.113.9',
        behaviors: ['دخول ناجح', 'نمط حقن (أنواع: SQLi، Path traversal…)'],
        severity: 'high',
        findingCount: 4,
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

  it('groups timeline events by source IP and orders them by first evidence line', () => {
    const findings = [
      finding({
        id: 'late',
        ruleId: 'LOG-004',
        title: 'دخول ناجح',
        severity: 'high',
        evidence: { sourceIp: '203.0.113.8', lineNumbers: [12, 15] },
      }),
      finding({
        id: 'early-1',
        title: 'مسار حساس',
        evidence: { sourceIp: '203.0.113.8', lineNumbers: [3, 8] },
      }),
      finding({
        id: 'early-2',
        ruleId: 'LOG-003',
        title: 'معدل أخطاء',
        evidence: { sourceIp: '203.0.113.8', lineNumbers: [3, 5] },
      }),
      finding({
        id: 'other-source',
        ruleId: 'LOG-004',
        title: 'دخول آخر',
        evidence: { sourceIp: '203.0.113.9', lineNumbers: [2, 4] },
      }),
    ];

    expect(groupSourceTimelines(findings)).toEqual([
      {
        sourceIp: '203.0.113.8',
        events: [
          { findingId: 'early-1', lineNumber: 3, title: 'مسار حساس', severity: 'medium' },
          { findingId: 'early-2', lineNumber: 3, title: 'معدل أخطاء', severity: 'medium' },
          { findingId: 'late', lineNumber: 12, title: 'دخول ناجح', severity: 'high' },
        ],
      },
      {
        sourceIp: '203.0.113.9',
        events: [{ findingId: 'other-source', lineNumber: 2, title: 'دخول آخر', severity: 'medium' }],
      },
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
        code: [],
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
        id: 'ev-1-LOG-004-1-login-113',
        ruleId: 'LOG-004',
        interpretation: 'صياغة جديدة لا تتضمن رقم السطر.',
      }),
      finding({
        id: 'second-LOG-004-2-login-207',
        ruleId: 'LOG-004',
        interpretation: 'تفسير مختلف تمامًا.',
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
