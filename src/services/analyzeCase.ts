// المسؤولة: العضوة الثانية
// STUB: يرجّع بيانات وهمية عشان صفحة Results تنبني بدون انتظار المحركات.
// يوم الربط يتبدّل بالتنفيذ الحقيقي: تحديد نوع كل ملف ← تشغيل المحرك المناسب ← ربط الـFindings بـevidenceId.

import type { AnalyzeCaseInput, CaseResult, Evidence, Finding } from '../types/analysis';

export async function analyzeCase(input: AnalyzeCaseInput): Promise<CaseResult> {
  const analyzedAt = new Date().toISOString();

  const evidence: Evidence[] = input.files.map((file, i) => ({
    id: `ev-${i + 1}`,
    file,
    filename: file.name,
    size: file.size,
    extension: file.name.includes('.') ? file.name.split('.').pop()!.toLowerCase() : '',
    kind: 'log',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    detectedType: null,
    extensionMatch: null,
    analyzedAt,
  }));

  const findings: Finding[] = evidence.length
    ? [
        {
          id: 'f-1',
          ruleId: 'LOG-001',
          evidenceId: evidence[0].id,
          title: 'Repeated Login Attempts',
          severity: 'medium',
          interpretation:
            'Multiple login attempts were detected from the same IP address within a short period. This may indicate automated login activity.',
          evidence: { lineNumbers: [120, 150], sourceIp: '192.0.2.15', count: 30, timeframe: '60 seconds' },
          recommendation:
            'Review authentication logs, investigate the source, and consider appropriate rate limiting.',
        },
      ]
    : [];

  return {
    caseReference: input.caseReference,
    analystName: input.analystName,
    evidence,
    findings,
    limitations: ['STUB — نتائج وهمية لحين ربط المحركات الحقيقية.'],
  };
}
