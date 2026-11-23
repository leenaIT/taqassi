import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { CaseResult, Evidence, Finding, SensitiveCodeFinding } from '../types/analysis';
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
    caseId: 'case-test',
    caseName: 'قضية اختبار',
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
        metadata: {
          cameraMake: 'Canon',
          cameraModel: 'Model-X',
          dateTimeOriginal: '2026:11:23 12:00:00',
          imageWidth: 1920,
          imageHeight: 1080,
          iso: 200,
          aperture: 'f/2.8',
          exposureTime: '1/250 s',
          gpsLatitude: '37.500000',
          gpsLongitude: '-122.250000',
        },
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
    actions: [],
    analysisRuns: [{
      id: 'analysis-log',
      evidenceId: 'ev-log',
      kind: 'apache-log',
      status: 'completed',
      startedAt: '2026-11-21T10:01:00.000Z',
      completedAt: '2026-11-21T10:01:02.000Z',
      summary: 'اكتمل تحليل السجل.',
    }],
  };
}

function renderReport(result: CaseResult): string {
  useCaseMock.mockReturnValue({ caseResult: result, setAnalystNotes: vi.fn() });
  return renderToStaticMarkup(<MemoryRouter><Report /></MemoryRouter>);
}

describe('digital evidence report', () => {
  beforeEach(() => useCaseMock.mockReset());

  it('renders a dynamic summary, evidence details, ordered indicators, and an appendix', () => {
    const html = renderReport(caseResult());

    expect(html).toContain('CASE-TEST');
    expect(html).not.toContain('بيانات تدريبية اصطناعية — ليست أدلة حقيقية.');
    expect(html).toContain('report-summary-title');
    expect(html).toContain('<dt>مؤشرات التحليل المحلي</dt><dd>3</dd>');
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
    expect(html).toContain('الشركة المصنّعة');
    expect(html).toContain('Canon');
    expect(html).toContain('العرض (بكسل)');
    expect(html).toContain('1920');
    expect(html).toContain('الارتفاع (بكسل)');
    expect(html).toContain('1080');
    expect(html).toContain('حساسية ISO');
    expect(html).toContain('200');
    expect(html).toContain('فتحة العدسة');
    expect(html).toContain('f/2.8');
    expect(html).toContain('زمن التعريض');
    expect(html).toContain('1/250 s');
    expect(html).toContain('خط الطول (GPS)');
    expect(html).toContain('-122.250000');
    expect(html).toContain('متوافق');
    expect(html).toContain('غير متوافق');
    expect(html).toContain('غير حاسمة');
    expect(html).toContain('sample.py');
    expect(html.indexOf('LOG-004')).toBeLessThan(html.indexOf('LOG-002'));
    expect(html.indexOf('LOG-002')).toBeLessThan(html.indexOf('CODE-002'));
    expect(html).toMatch(/و\s+\d+ أخرى/);
    expect(html).toContain('نتيجة المقارنة');
    expect(html).toMatch(/\d{2}:\d{2}:\d{2}\.\d{3}/);
    expect(html).not.toContain('مدة الفحص بين البصمتين');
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

  it('shows a helpful empty state instead of presenting empty analysis sections as completed', () => {
    const result = caseResult();
    result.findings = [];
    result.analysisRuns = [];
    result.evidence = result.evidence.map((item) => ({
      ...item,
      metadata: undefined,
      metadataStatus: undefined,
      analysisStatus: undefined,
      preAnalysisHash: undefined,
      postAnalysisHash: undefined,
    }));
    const html = renderReport(result);

    expect(html).toContain('لم يبدأ أي تحليل بعد');
    expect(html).toContain('انتقل إلى التحليل');
    expect(html).not.toContain('id="report-findings-title"');
    expect(html).not.toContain('id="report-recommendations-title"');
    expect(html).not.toContain('id="report-timeline-title"');
    expect(html).not.toContain('id="report-exif-title"');
  });

  it('renders compact Code Security results without exposing secret values', () => {
    const result = caseResult();
    result.evidence.push(evidence({
      id: 'ev-code',
      filename: 'vulnerable-project-sample.zip',
      kind: 'code',
      analyzedAt: '2026-11-21T10:02:00.000Z',
    }));
    result.codeSecurityScans = [{
      evidenceId: 'ev-code',
      filename: 'vulnerable-project-sample.zip',
      status: 'completed',
      scannedAt: '2026-11-21T10:02:00.000Z',
      result: {
        status: 'ok',
        fileCount: 2,
        files: ['cases.py', 'fake_token.py'],
        tools: {
          semgrep: { status: 'ok', message: 'اكتمل الفحص.' },
          gitleaks: { status: 'ok', message: 'اكتمل الفحص.' },
        },
        linked_findings: [{
          cwe: 89,
          file: 'cases.py',
          line: 10,
          nca_control: '1-6-3-1',
          reason_ar: 'استخدام استعلام SQL مع مدخل غير موثوق.',
        }],
        secrets_findings: [{
          file: 'fake_token.py',
          line: 3,
          rule_id: 'generic-api-key',
          secret: 'training-secret-value',
        } as SensitiveCodeFinding],
        disclaimer_ar: 'مؤشرات للمراجعة.',
      },
    }];
    result.analysisRuns?.push({
      id: 'analysis-code',
      evidenceId: 'ev-code',
      kind: 'code-security',
      status: 'completed',
      startedAt: '2026-11-21T10:01:30.000Z',
      completedAt: '2026-11-21T10:02:00.000Z',
      summary: 'اكتمل فحص أمان الكود.',
    });
    const html = renderReport(result);

    expect(html).toContain('مؤشرات الكود المرتبطة بضوابط');
    expect(html).toContain('<dt>مؤشرات فحص أمان الكود</dt><dd>1</dd>');
    expect(html).toContain('<dt>ضوابط <bdi dir="ltr">NCA ECC</bdi> المرتبطة</dt><dd>1</dd>');
    expect(html).toContain('<dt>أسرار محتملة</dt><dd>1</dd>');
    expect(html.match(/class="report-logo"/g)).toHaveLength(1);
    expect(html).not.toContain('id="compliance-report-title"');
    expect(html).toContain('CWE-89');
    expect(html).toContain('1-6-3-1');
    expect(html).toContain('الإجراء المقترح');
    expect(html).toContain('استخدام استعلام SQL مع مدخل غير موثوق.');
    expect(html).toContain('نتائج <bdi dir="ltr">Gitleaks</bdi>: مؤشرات أسرار محتملة');
    expect(html).toContain('النوع: مفتاح <bdi dir="ltr">API</bdi> محتمل');
    expect(html).not.toContain('training-secret-value');
  });

  it('does not claim there are no findings or recommendations when code results exist', () => {
    const result = caseResult();
    result.findings = [];
    result.analysisRuns = [];
    result.codeSecurityScans = [{
      evidenceId: 'ev-code',
      filename: 'project.zip',
      status: 'completed',
      scannedAt: '2026-11-21T10:02:00.000Z',
      result: {
        status: 'ok',
        fileCount: 1,
        files: ['app.py'],
        tools: {
          semgrep: { status: 'ok', message: '' },
          gitleaks: { status: 'ok', message: '' },
        },
        linked_findings: [{
          cwe: 89,
          file: 'app.py',
          line: 3,
          nca_control: '1-6-3-1',
          reason_ar: 'تصل مدخلات غير موثوقة إلى استعلام.',
        }],
        secrets_findings: [],
        disclaimer_ar: '',
      },
    }];

    const html = renderReport(result);

    expect(html).toContain('CWE-89');
    expect(html).not.toContain('لم تُسجّل مؤشرات ضمن الفحوصات المنفذة');
    expect(html).not.toContain('لا توجد توصيات مرتبطة بالمؤشرات.');
    expect(html).toContain('الإجراء المقترح متاح بجانب كل مؤشر');
  });

  it('shows only the latest completed code scan while retaining activity history', () => {
    const result = caseResult();
    result.findings = [];
    result.evidence = [evidence({
      id: 'ev-code',
      filename: 'project.zip',
      kind: 'code',
      analyzedAt: '2026-11-21T11:00:00.000Z',
    })];
    const scanResult = (cwe: number, file: string) => ({
      status: 'ok',
      fileCount: 1,
      files: [file],
      tools: {
        semgrep: { status: 'ok', message: '' },
        gitleaks: { status: 'ok', message: '' },
      },
      linked_findings: [{
        cwe,
        file,
        line: 5,
        nca_control: cwe === 22 ? 'old-control' : 'current-control',
        reason_ar: `تفاصيل ${file}.`,
      }],
      secrets_findings: [],
      disclaimer_ar: '',
    });
    result.codeSecurityScans = [
      {
        evidenceId: 'ev-code',
        filename: 'project.zip',
        status: 'completed',
        scannedAt: '2026-11-21T10:00:00.000Z',
        result: scanResult(22, 'old.py'),
      },
      {
        evidenceId: 'ev-code',
        filename: 'project.zip',
        status: 'completed',
        scannedAt: '2026-11-21T11:00:00.000Z',
        result: scanResult(89, 'current.py'),
      },
    ];
    result.analysisRuns = [
      {
        id: 'old-run',
        evidenceId: 'ev-code',
        kind: 'code-security',
        status: 'completed',
        startedAt: '2026-11-21T09:59:00.000Z',
        completedAt: '2026-11-21T10:00:00.000Z',
        summary: 'نتيجة سابقة.',
      },
      {
        id: 'latest-run',
        evidenceId: 'ev-code',
        kind: 'code-security',
        status: 'completed',
        startedAt: '2026-11-21T10:59:00.000Z',
        completedAt: '2026-11-21T11:00:00.000Z',
        summary: 'النتيجة الحالية.',
      },
    ];
    result.actions = [
      {
        id: 'old-action',
        kind: 'analysis-completed',
        timestamp: '2026-11-21T10:00:00.000Z',
        evidenceId: 'ev-code',
        description: 'حدث فحص سابق محفوظ.',
      },
      {
        id: 'latest-action',
        kind: 'analysis-completed',
        timestamp: '2026-11-21T11:00:00.000Z',
        evidenceId: 'ev-code',
        description: 'حدث الفحص الأحدث محفوظ.',
      },
    ];

    const html = renderReport(result);
    const evidenceSection = html.slice(html.indexOf('id="report-evidence-title"'), html.indexOf('id="report-code-security-title"'));
    const codeSection = html.slice(html.indexOf('id="report-code-security-title"'), html.indexOf('id="report-limitations-title"'));

    expect(evidenceSection).toContain('2026-11-21T11:00:00.000Z');
    expect(evidenceSection).not.toContain('2026-11-21T10:00:00.000Z');
    expect(codeSection).toContain('CWE-89');
    expect(codeSection).not.toContain('CWE-22');
    expect(html).toContain('حدث فحص سابق محفوظ.');
    expect(html).toContain('حدث الفحص الأحدث محفوظ.');
  });

  it('renders an image-specific report with metadata and integrity in the main report', () => {
    const result = caseResult();
    const image = result.evidence.find((item) => item.id === 'ev-image')!;
    result.evidence = [{
      ...image,
      metadata: {
        ...image.metadata,
        software: 'Camera Suite',
        userComment: 'Evidence capture',
        gpsAltitudeMeters: 12.5,
      },
      preAnalysisHash: { sha256: 'b'.repeat(64), calculatedAt: '2026-11-23T12:00:00.000Z' },
      postAnalysisHash: { sha256: 'b'.repeat(64), calculatedAt: '2026-11-23T12:00:01.000Z' },
      integrityStatus: 'verified',
      hashVerification: 'match',
      expectedHash: 'b'.repeat(64),
    }];
    result.findings = [];
    result.analysisRuns = [{
      id: 'analysis-image',
      evidenceId: 'ev-image',
      kind: 'image-metadata',
      status: 'completed',
      startedAt: '2026-11-23T12:00:00.000Z',
      completedAt: '2026-11-23T12:00:01.000Z',
    }];
    result.codeSecurityScans = [];
    result.actions = [{
      id: 'image-action',
      kind: 'analysis-completed',
      evidenceId: 'ev-image',
      timestamp: '2026-11-23T12:00:01.000Z',
      description: 'اكتمل استخراج بيانات الصورة.',
    }];
    result.limitations = ['ربط النتائج بضوابط NCA ECC استرشادي.'];

    const html = renderReport(result);
    const sectionPositions = [
      html.indexOf('id="image-information-title"'),
      html.indexOf('id="image-exif-title"'),
      html.indexOf('id="image-integrity-title"'),
    ];
    const exifSection = html.slice(
      sectionPositions[1],
      html.indexOf('id="image-integrity-title"'),
    );

    expect(html).toContain('تقرير تحليل الصورة');
    expect(sectionPositions.every((position) => position >= 0)).toBe(true);
    expect(sectionPositions).toEqual([...sectionPositions].sort((left, right) => left - right));
    expect(html.match(/class="report-section"/g)).toHaveLength(3);
    expect(html).toMatch(/<time dateTime="[^"]+">\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}<\/time>/);
    expect(html).toContain('نوع الملف الفعلي');
    expect(html).toContain('JPEG image');
    expect(html).toContain('1920 × 1080 px');
    expect(html).toContain('مطابقة الامتداد');
    expect(html).toContain('الشركة المصنّعة');
    expect(exifSection).toContain('تاريخ الالتقاط');
    expect(exifSection).toContain('2026/11/23 12:00:00');
    expect(exifSection).not.toContain('أبعاد الصورة');
    expect(exifSection).not.toContain('photo.jpg');
    expect(exifSection).toContain('<dd dir="ltr">2026/11/23 12:00:00</dd>');
    expect(exifSection).toContain('Camera Suite');
    expect(exifSection).toContain('Evidence capture');
    expect(exifSection).toContain('الارتفاع عن سطح البحر');
    expect(html).toContain('حساسية ISO');
    expect(html).toContain('خط العرض (GPS)');
    expect(html).toContain('خط الطول (GPS)');
    expect(html.match(/Canon/g)).toHaveLength(1);
    expect(html.match(/photo\.jpg/g)).toHaveLength(1);
    expect(html).toContain('سلامة الدليل متحققة');
    expect(html).toContain('مطابقة البصمة المرجعية');
    expect(html).toContain('b'.repeat(64));
    expect(html).not.toContain('ملخص التحليل');
    expect(html).not.toContain('مؤشرات فحص أمان الكود');
    expect(html).not.toContain('NCA ECC');
    expect(html).not.toContain('id="report-findings-title"');
    expect(html).not.toContain('id="report-recommendations-title"');
    expect(html).not.toContain('id="report-exif-title"');
    expect(html).not.toContain('عدد الملفات المفحوصة');
    expect(html).not.toContain('ملاحظات التحليل');
    expect(html).not.toContain('ملحق تقني');
    expect(html).not.toContain('التوقيتات المسجلة');
    expect(html).not.toContain('سجل الإجراءات داخل التطبيق');
    expect(html).not.toContain('2026-11-23T12:00:00.000Z');
    expect(html).not.toContain('2026-11-23T12:00:01.000Z');
    expect(html).not.toContain('قد تتضمن البيانات موقعًا دقيقًا');
  });

  it('does not invent image metadata when dimensions and EXIF are unavailable', () => {
    const result = caseResult();
    result.evidence = [evidence({
      id: 'ev-image-no-exif',
      filename: 'unknown.png',
      kind: 'image',
      detectedType: 'PNG image',
      extensionMatch: null,
      integrityStatus: 'unverified',
      metadataStatus: 'لم تُعثر على وسوم EXIF مدعومة في PNG image أو تعذر قراءتها.',
      analyzedAt: undefined,
    })];
    result.findings = [];
    result.analysisRuns = [];
    result.codeSecurityScans = [];
    result.actions = [];

    const html = renderReport(result);

    expect(html).not.toContain('<dt>أبعاد الصورة</dt>');
    expect(html).toContain('مطابقة الامتداد</dt><dd>غير حاسمة</dd>');
    expect(html).toContain('لم تُعثر على بيانات EXIF مدعومة أو تعذرت قراءتها.');
    expect(html).toContain('بصمة SHA-256</dt><dd>غير متاحة</dd>');
    expect(html).not.toContain('حساسية ISO');
    expect(html).not.toContain('خط العرض (GPS)');
    expect(html).not.toContain('ملحق تقني');
  });

  it('labels and limits a single-file report without case or analyst fields', () => {
    const result = caseResult();
    result.isSingleFile = true;
    result.caseName = undefined;
    result.caseReference = '';
    result.analystName = undefined;
    result.caseDescription = undefined;
    result.evidence = [result.evidence[0]];
    result.findings = result.findings.filter((item) => item.evidenceId === 'ev-log');
    result.analysisRuns = result.analysisRuns?.filter((run) => run.evidenceId === 'ev-log');

    const html = renderReport(result);

    expect(html).not.toContain('نطاق التقرير');
    expect(html).not.toContain('تحليل ملف منفرد');
    expect(html).toContain('access.log');
    expect(html).not.toContain('قضية اختبار');
    expect(html).not.toContain('محلل تجريبي');
    expect(html).not.toContain('ملاحظة مرتبطة بالقضية.');
    expect(html).not.toContain('sample.py');
    expect(html).not.toContain('photo.jpg');
  });
});
