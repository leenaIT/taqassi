import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { CaseResult, Evidence, Finding } from '../types/analysis';
import Results from './Results';

const { useCaseMock } = vi.hoisted(() => ({ useCaseMock: vi.fn() }));
vi.mock('../context/CaseContext', () => ({ useCase: useCaseMock }));

function evidence(id: string, filename: string, kind: Evidence['kind']): Evidence {
  return {
    id,
    file: new File(['sample'], filename),
    filename,
    size: 6,
    extension: filename.split('.').pop() ?? '',
    kind,
    integrityStatus: 'unverified',
    detectedType: null,
    extensionMatch: null,
    analysisStatus: 'جاهز للتحليل عند الطلب.',
  };
}

function finding(id: string, evidenceId: string): Finding {
  return {
    id,
    evidenceId,
    ruleId: 'LOG-002',
    title: evidenceId === 'ev-2' ? 'طلب إلى مسار حساس: /.env' : 'مؤشر من دليل آخر',
    severity: 'medium',
    interpretation: 'طلب تدريبي يحتاج إلى مراجعة.',
    evidence: { sourceIp: '203.0.113.45', lineNumbers: [3] },
    recommendation: 'راجع سياق الطلب.',
  };
}

function demoCase(): CaseResult {
  return {
    caseName: 'قضية تدريبية',
    caseReference: 'DEMO-001',
    evidence: [
      evidence('ev-1', 'TAQASSI_Demo_Landscape_EXIF.jpg', 'image'),
      evidence('ev-2', 'web-attack-scenario.log', 'log'),
      evidence('ev-3', 'vulnerable-project-sample.zip', 'code'),
    ],
    findings: [],
    limitations: [],
    isDemo: true,
    analysisRuns: [],
    actions: [],
  };
}

function renderResults(result: CaseResult, entry: string, savedCaseResult: CaseResult | null = null): string {
  useCaseMock.mockReturnValue({
    caseResult: result,
    setCaseResult: vi.fn(),
    savedCaseResults: savedCaseResult ? [savedCaseResult] : [],
    setSavedCaseResults: vi.fn(),
    setAnalystNotes: vi.fn(),
  });
  return renderToStaticMarkup(
    <MemoryRouter initialEntries={[entry]}>
      <Routes><Route path="/case" element={<Results />} /></Routes>
    </MemoryRouter>,
  );
}

describe('demo workspace', () => {
  beforeEach(() => useCaseMock.mockReset());

  it('shows exactly three demo file cards without any pre-analysis integrity warning', () => {
    const html = renderResults(demoCase(), '/case');

    expect((html.match(/class="demo-file-card"/g) ?? [])).toHaveLength(3);
    expect(html).toContain('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(html).toContain('صورة تحتوي بيانات EXIF');
    expect(html).toContain('web-attack-scenario.log');
    expect(html).toContain('سجل Apache يحتوي سيناريو هجوم');
    expect(html).toContain('vulnerable-project-sample.zip');
    expect(html).toContain('مشروع كود يحتوي على ثغرات');
    expect((html.match(/حلّل هذا الملف/g) ?? [])).toHaveLength(3);
    expect(html).not.toContain('سلامة الدليل');
    expect(html).not.toContain('لم يُتحقق من سلامة الدليل');
  });

  it('offers a way back to a saved case from the demo file picker', () => {
    const previousCase = demoCase();
    previousCase.isDemo = false;
    previousCase.caseReference = 'CASE-SAVED';

    const html = renderResults(demoCase(), '/case', previousCase);

    expect(html).toContain('العودة للجلسة السابقة');
  });

  it('keeps the manual case workspace on its existing evidence flow', () => {
    const result = demoCase();
    result.isDemo = false;
    const html = renderResults(result, '/case?section=evidence');

    expect(html).toContain('role="tablist" aria-label="أقسام القضية"');
    expect(html).toContain('workspace-tab-overview');
    expect(html).toContain('سجل الإجراءات');
    expect(html).not.toContain('demo-file-card');
  });

  it('shows available camera, dimension, exposure, and GPS metadata on the evidence card', () => {
    const result = demoCase();
    result.isDemo = false;
    result.evidence[0] = {
      ...result.evidence[0],
      detectedType: 'PNG image',
      metadataStatus: 'تم استخراج أبعاد الصورة المتاحة ووسوم EXIF المدعومة.',
      metadata: {
        cameraMake: 'Canon',
        cameraModel: 'Model-X',
        software: 'Camera Suite',
        dateTimeOriginal: '2026:11:23 12:00:00',
        imageWidth: 1920,
        imageHeight: 1080,
        iso: 200,
        aperture: 'f/2.8',
        exposureTime: '1/250 s',
        gpsLatitude: '37.500000',
        gpsLongitude: '-122.250000',
      },
    };

    const html = renderResults(result, '/case?section=evidence');

    expect(html).toContain('الشركة المصنّعة');
    expect(html).toContain('أبعاد الصورة');
    expect(html).toContain('1920 × 1080 px');
    expect(html).toContain('2026/11/23 12:00:00');
    expect(html).toContain('Camera Suite');
    expect(html).toContain('حساسية ISO');
    expect(html).toContain('فتحة العدسة');
    expect(html).toContain('زمن التعريض');
    expect(html).toContain('خط العرض (GPS)');
    expect(html).toContain('خط الطول (GPS)');
    expect(html).toContain('-122.250000');
    expect(html).toContain('<dl class="image-exif-grid">');
    expect(html).toContain('<div><dt>الشركة المصنّعة</dt><dd dir="auto">Canon</dd></div>');
    expect(html).toContain('<div><dt>أبعاد الصورة</dt><dd dir="ltr">1920 × 1080 px</dd></div>');
    expect(html).not.toContain('قد تتضمن البيانات موقعًا دقيقًا. راجعها قبل مشاركة التقرير.');
  });

  it('uses the shared EXIF grid on the selected demo image result', () => {
    const result = demoCase();
    result.analysisRuns = [{
      id: 'image-analysis',
      evidenceId: 'ev-1',
      kind: 'image-metadata',
      status: 'completed',
      startedAt: '2026-11-23T12:00:00.000Z',
      completedAt: '2026-11-23T12:00:01.000Z',
    }];
    result.evidence[0] = {
      ...result.evidence[0],
      metadata: {
        cameraMake: 'Canon',
        cameraModel: 'EOS R6',
        dateTimeOriginal: '2026:11:20 17:35:20',
        imageWidth: 1536,
        imageHeight: 1024,
        gpsLatitude: '24.713600',
        gpsLongitude: '46.675300',
      },
    };

    const html = renderResults(result, '/case?evidenceId=ev-1');

    expect(html).toContain('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(html).toContain('2026/11/20 17:35:20');
    expect(html).toContain('1536 × 1024 px');
    expect(html).toContain('خط العرض (GPS)');
    expect(html).toContain('خط الطول (GPS)');
    expect(html).toContain('<dl class="image-exif-grid">');
    expect(html).not.toContain('قد تتضمن البيانات موقعًا دقيقًا. راجعها قبل مشاركة التقرير.');
  });

  it('shows the single-file analysis workspace without case navigation or metadata', () => {
    const result = demoCase();
    result.isDemo = false;
    result.isSingleFile = true;
    result.caseName = undefined;
    result.caseReference = '';
    result.analystName = undefined;
    result.caseDescription = undefined;
    result.evidence = [result.evidence[1]];
    const html = renderResults(result, '/case');

    expect(html).toContain('تحليل ملف منفرد');
    expect(html).toContain('web-attack-scenario.log');
    expect(html).toContain('ابدأ التحليل');
    expect(html).not.toContain('أقسام القضية');
    expect(html).not.toContain('قضية تدريبية');
    expect(html).not.toContain('اسم المحلل');
  });

  it('opens the single-file report route with file details', () => {
    const result = demoCase();
    result.isDemo = false;
    result.isSingleFile = true;
    result.evidence = [result.evidence[1]];
    result.analysisRuns = [{
      id: 'log-run',
      evidenceId: 'ev-2',
      kind: 'apache-log',
      status: 'completed',
      startedAt: '2026-11-22T10:00:00.000Z',
      completedAt: '2026-11-22T10:00:01.000Z',
    }];
    const html = renderResults(result, '/case?section=report');

    expect(html).not.toContain('نطاق التقرير');
    expect(html).not.toContain('تحليل ملف منفرد');
    expect(html).toContain('web-attack-scenario.log');
    expect(html).not.toContain('قضية تدريبية');
  });

  it('keeps the selected demo result isolated and hides verification before analysis', () => {
    const html = renderResults(demoCase(), '/case?evidenceId=ev-2&demoView=report');

    expect(html).toContain('web-attack-scenario.log');
    expect(html).not.toContain('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(html).not.toContain('vulnerable-project-sample.zip');
    expect(html).toContain('رجوع للملفات');
    expect(html).toContain('حلّل هذا الملف');
    expect(html).not.toContain('SHA-256');
    expect(html).not.toContain('حالة التحقق');
    expect(html).not.toContain('لم يُتحقق من سلامة الدليل');
  });

  it('shows both hashes, verification, and only selected evidence findings after analysis', () => {
    const result = demoCase();
    result.evidence[1] = {
      ...result.evidence[1],
      integrityStatus: 'verified',
      preAnalysisHash: { sha256: 'b'.repeat(64), calculatedAt: '2026-11-22T10:00:00.000Z' },
      postAnalysisHash: { sha256: 'b'.repeat(64), calculatedAt: '2026-11-22T10:00:01.000Z' },
      analyzedAt: '2026-11-22T10:00:01.000Z',
      analysisStatus: 'اكتمل تحليل السجل.',
    };
    result.findings = [finding('log-result', 'ev-2'), finding('other-result', 'ev-1')];
    result.analysisRuns = [{
      id: 'log-run',
      evidenceId: 'ev-2',
      kind: 'apache-log',
      status: 'completed',
      startedAt: '2026-11-22T10:00:00.000Z',
      completedAt: '2026-11-22T10:00:01.000Z',
    }];
    const html = renderResults(result, '/case?evidenceId=ev-2');

    expect(html).toContain('قبل التحليل · SHA-256');
    expect(html).toContain('بعد التحليل · SHA-256');
    expect(html).toContain('حالة التحقق:');
    expect(html).toContain('طلب إلى مسار حساس: /.env');
    expect(html).not.toContain('مؤشر من دليل آخر');
    expect(html).not.toContain('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(html).not.toContain('vulnerable-project-sample.zip');
  });

  it('hides the generic successful code-scan message from the demo result', () => {
    const result = demoCase();
    result.evidence[2].analysisStatus = 'اكتمل فحص أمان الكود باستخدام Semgrep وGitleaks.';
    result.analysisRuns = [{
      id: 'code-run',
      evidenceId: 'ev-3',
      kind: 'code-security',
      status: 'completed',
      startedAt: '2026-11-22T10:00:00.000Z',
      completedAt: '2026-11-22T10:00:01.000Z',
    }];

    const html = renderResults(result, '/case?evidenceId=ev-3');

    expect(html).not.toContain('اكتمل فحص أمان الكود باستخدام Semgrep وGitleaks.');
    expect(html).toContain('نتيجة فحص أمان الكود');
  });

  it.each(['demo', 'single-file', 'case-analysis', 'case-findings'])(
    'shows a failed code scan only once in the %s view and preserves integrity details',
    (view) => {
      const result = demoCase();
      const message = 'تعذر إكمال الفحص على الخادم حاليًا. حاول لاحقًا.';
      const hash = 'c'.repeat(64);
      result.evidence[2] = {
        ...result.evidence[2],
        error: message,
        analyzedAt: '2026-11-23T12:00:00.000Z',
        analysisStatus: 'تعذر إكمال التحليل؛ راجع رسالة الخطأ وحاول مجددًا.',
        integrityStatus: 'verified',
        preAnalysisHash: { sha256: hash, calculatedAt: '2026-11-23T12:00:00.000Z' },
        postAnalysisHash: { sha256: hash, calculatedAt: '2026-11-23T12:00:01.000Z' },
      };
      result.analysisRuns = [{
        id: 'failed-code-run', evidenceId: 'ev-3', kind: 'code-security', status: 'failed',
        startedAt: '2026-11-23T12:00:00.000Z', error: message,
      }];
      result.codeSecurityScans = [{
        evidenceId: 'ev-3', filename: result.evidence[2].filename,
        status: 'failed', scannedAt: '2026-11-23T12:00:01.000Z', error: message,
      }];
      let entry = '/case?evidenceId=ev-3';
      if (view === 'single-file') {
        result.isDemo = false;
        result.isSingleFile = true;
        result.evidence = [result.evidence[2]];
        entry = '/case';
      } else if (view.startsWith('case-')) {
        result.isDemo = false;
        entry = `/case?section=${view === 'case-analysis' ? 'analysis' : 'findings'}`;
      }

      const html = renderResults(result, entry);

      expect(html.split(message)).toHaveLength(2);
      expect(html).toContain('role="alert"');
      expect(html).not.toContain('data-status="complete"');
      expect(result.evidence.find((item) => item.id === 'ev-3')?.integrityStatus).toBe('verified');
      if (view === 'demo' || view === 'single-file') {
        expect(html).toContain(hash);
        const sectionHeading = view === 'demo' ? 'نتيجة فحص أمان الكود' : 'فحص أمان الكود</h3>';
        expect(html.indexOf(sectionHeading)).toBeLessThan(html.indexOf(message));
      }
    },
  );

  it('filters the demo report to the selected evidence and its findings', () => {
    const result = demoCase();
    result.evidence[1] = {
      ...result.evidence[1],
      integrityStatus: 'verified',
      preAnalysisHash: { sha256: 'a'.repeat(64), calculatedAt: '2026-11-22T10:00:00.000Z' },
      postAnalysisHash: { sha256: 'a'.repeat(64), calculatedAt: '2026-11-22T10:00:01.000Z' },
      analyzedAt: '2026-11-22T10:00:01.000Z',
      analysisStatus: 'اكتمل تحليل السجل.',
    };
    result.findings = [finding('log-result', 'ev-2'), finding('other-result', 'ev-1')];
    result.analysisRuns = [{
      id: 'log-run',
      evidenceId: 'ev-2',
      kind: 'apache-log',
      status: 'completed',
      startedAt: '2026-11-22T10:00:00.000Z',
      completedAt: '2026-11-22T10:00:01.000Z',
      summary: 'اكتمل تحليل السجل.',
    }];
    const html = renderResults(result, '/case?evidenceId=ev-2&demoView=report');

    expect(html).toContain('web-attack-scenario.log');
    expect(html).toContain('طلب إلى مسار حساس: /.env');
    expect(html).not.toContain('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(html).not.toContain('مؤشر من دليل آخر');
    expect(html).not.toContain('vulnerable-project-sample.zip');
  });

  it('offers a case report only after manual analyses and filters to analyzed demo files', () => {
    const result = demoCase();
    result.analysisRuns = [{
      id: 'log-run',
      evidenceId: 'ev-2',
      kind: 'apache-log',
      status: 'completed',
      startedAt: '2026-11-22T10:00:00.000Z',
      completedAt: '2026-11-22T10:00:01.000Z',
      summary: 'اكتمل تحليل السجل.',
    }];

    const pickerHtml = renderResults(result, '/case');
    const reportHtml = renderResults(result, '/case?demoView=case-report');

    expect(pickerHtml).toContain('تقرير القضية');
    expect(reportHtml).not.toContain('نطاق التقرير');
    expect(reportHtml).not.toContain('القضية — الأدلة التي شُغّل تحليلها');
    expect(reportHtml).toContain('web-attack-scenario.log');
    expect(reportHtml).not.toContain('TAQASSI_Demo_Landscape_EXIF.jpg');
    expect(reportHtml).not.toContain('vulnerable-project-sample.zip');
  });
});
