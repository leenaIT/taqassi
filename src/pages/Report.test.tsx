import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { CaseResult, Evidence, Finding } from '../types/analysis';
import Report from './Report';

const { useCaseMock } = vi.hoisted(() => ({ useCaseMock: vi.fn() }));
vi.mock('../context/CaseContext', () => ({ useCase: useCaseMock }));

function evidence({
  id,
  filename,
  kind,
  ...overrides
}: Partial<Evidence> & Pick<Evidence, 'id' | 'filename' | 'kind'>): Evidence {
  return {
    id,
    file: new File(['test'], filename),
    filename,
    size: 4,
    extension: filename.split('.').pop() ?? '',
    kind,
    integrityStatus: 'verified',
    detectedType: null,
    extensionMatch: true,
    analyzedAt: '2026-11-21T10:00:00.000Z',
    ...overrides,
  };
}

function finding({
  id,
  ruleId,
  severity,
  title,
  ...overrides
}: Partial<Finding> & Pick<Finding, 'id' | 'ruleId' | 'severity' | 'title'>): Finding {
  return {
    id,
    evidenceId: 'ev-log',
    ruleId,
    title,
    severity,
    interpretation: 'تفسير ناتج عن الفحص.',
    evidence: { lineNumbers: [1] },
    recommendation: 'راجع النتيجة في سياقها.',
    ...overrides,
  };
}

function caseResult(): CaseResult {
  return {
    caseReference: 'CASE-TEST',
    analystName: 'محلل تجريبي',
    evidence: [
      evidence({
        id: 'ev-log',
        filename: 'access.log',
        kind: 'log',
        detectedType: 'Apache log',
        extensionMatch: true,
        preAnalysisHash: { sha256: 'a'.repeat(64), calculatedAt: '2026-11-21T10:00:00.000Z' },
        postAnalysisHash: { sha256: 'a'.repeat(64), calculatedAt: '2026-11-21T10:01:00.000Z' },
        expectedHash: 'a'.repeat(64),
        hashVerification: 'match',
        analysisStatus: 'قُرئت أسطر Apache صالحة.',
      }),
      evidence({
        id: 'ev-python',
        filename: 'sample.py',
        kind: 'python',
        extensionMatch: null,
        integrityStatus: 'unverified',
        analysisStatus: 'اكتمل الفحص الساكن.',
      }),
      evidence({
        id: 'ev-image',
        filename: 'photo.jpg',
        kind: 'image',
        detectedType: 'JPEG image',
        extensionMatch: false,
        metadataStatus: 'تم استخراج وسوم EXIF.',
        metadata: { gpsLatitude: 'موقع توضيحي', cameraModel: 'كاميرا اختبار' },
      }),
    ],
    findings: [
      finding({
        id: 'ev-LOG-004-53-login-57',
        ruleId: 'LOG-004',
        severity: 'high',
        title: 'دخول ناجح بعد محاولات فاشلة',
        evidenceId: 'ev-log',
        interpretation: 'سطر الدخول الناجح 57 وسطر الطلب اللاحق 58.',
        evidence: {
          sourceIp: '198.51.100.25',
          lineNumbers: [53, 54, 55, 57, 58],
          snippet: 'POST /login HTTP/1.1 302',
          count: 5,
          timeframe: '10 دقائق',
        },
      }),
      finding({
        id: 'sensitive-path',
        ruleId: 'LOG-002',
        severity: 'medium',
        title: 'طلب إلى مسار حساس: /.env',
        evidenceId: 'ev-log',
        evidence: {
          sourceIp: '198.51.100.25',
          lineNumbers: Array.from({ length: 12 }, (_, index) => index + 1),
          snippet: 'GET /.env HTTP/1.1 404',
          count: 1,
        },
        recommendation: 'راجع إعدادات الوصول.',
      }),
      finding({
        id: 'code-finding',
        ruleId: 'CODE-002',
        severity: 'low',
        title: 'مؤشر برمجي',
        evidenceId: 'ev-python',
      }),
    ],
    limitations: [
      'الفحوصات مؤشرات محدودة للمراجعة.',
      'تحليل السجلات يدعم Apache فقط.',
      'فحص Python ساكن.',
      'استخراج EXIF محدود.',
    ],
    isDemo: true,
    analystNotes: 'ملاحظة مرتبطة بالقضية.',
  };
}

function renderReport(result: CaseResult): string {
  useCaseMock.mockReturnValue({ caseResult: result, setAnalystNotes: vi.fn() });
  return renderToStaticMarkup(<MemoryRouter><Report /></MemoryRouter>);
}

describe('digital evidence report', () => {
  beforeEach(() => useCaseMock.mockReset());

  it('renders a dynamic summary, ordered indicators, compact evidence, and an appendix', () => {
    const html = renderReport(caseResult());

    expect(html).toContain('CASE-TEST');
    expect(html).toContain('بيانات تدريبية اصطناعية');
    expect(html).toContain('عدد المصادر المشبوهة');
    expect(html).toContain('198.51.100.25');
    expect(html).toContain('سطر الدخول الناجح');
    expect(html).toContain('POST /login HTTP/1.1 302');
    expect(html).toContain('المصدر:');
    expect(html).toContain('العدد: 5');
    expect(html).toContain('المدة: 10 دقائق');
    expect(html).toContain('الخط الزمني');
    const timeline = html.slice(html.indexOf('id="report-timeline-title"'), html.indexOf('id="report-findings-title"'));
    expect(timeline.indexOf('السطر 1')).toBeLessThan(timeline.indexOf('السطر 53'));
    expect(html).toContain('التوقيع');
    expect(html).toContain('مطابقة الامتداد');
    expect(html).toContain('Apache log');
    expect(html).toContain('لا يوجد توقيع مدعوم');
    expect(html).toContain('متوافق');
    expect(html).toContain('غير متوافق');
    expect(html).toContain('غير حاسمة');
    expect(html).toContain('تحتاج إلى مراجعة');
    expect(html).toContain('sample.py');
    expect(html.indexOf('LOG-004')).toBeLessThan(html.indexOf('LOG-002'));
    expect(html.indexOf('LOG-002')).toBeLessThan(html.indexOf('CODE-002'));
    expect(html).toMatch(/و\s+\d+ أخرى/);
    expect(html).toContain('نتيجة المقارنة');
    expect(html).toMatch(/\d{2}:\d{2}:\d{2}\.\d{3}/);
    expect(html).toContain('مدة الفحص بين البصمتين: 60,000 ملّي ثانية');
    expect(html).toContain('قد تتضمن البيانات موقعًا دقيقًا');
    expect(html).toContain('ملاحظة مرتبطة بالقضية.');
    expect(html).toContain('لا يثبت التقرير وقوع اختراق أو هوية فاعل');
    expect(html).toContain('حفظ التقرير PDF');
    expect(html).not.toMatch(/[٠-٩]/);
  });

  it('only includes limitations for file types present in the case', () => {
    const result = caseResult();
    result.evidence = result.evidence.filter((item) => item.kind !== 'image');
    const html = renderReport(result);

    expect(html).toContain('تحليل السجلات يدعم Apache فقط.');
    expect(html).toContain('فحص Python ساكن.');
    expect(html).not.toContain('استخراج EXIF محدود.');
  });
});
