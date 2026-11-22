import { useRef, useState, type KeyboardEvent } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import ComplianceReport from '../components/compliance/ComplianceReport';
import DemoButton from '../components/DemoButton';
import EvidenceCard from '../components/EvidenceCard';
import FindingCard from '../components/FindingCard';
import ProcessingProgress from '../components/ProcessingProgress';
import { useCase } from '../context/CaseContext';
import { runEvidenceAnalysis } from '../services/caseWorkspace';
import type { AnalysisStage, CaseResult, Evidence } from '../types/analysis';
import { integrityLabels } from '../utils/evidenceDisplay';
import { metadataLabel } from '../utils/metadataLabels';
import Report from './Report';

export type WorkspaceSection = 'overview' | 'evidence' | 'analysis' | 'findings' | 'report';

const sections: Array<{ id: WorkspaceSection; label: string }> = [
  { id: 'overview', label: 'نظرة عامة' },
  { id: 'evidence', label: 'الأدلة' },
  { id: 'analysis', label: 'التحليل' },
  { id: 'findings', label: 'النتائج' },
  { id: 'report', label: 'التقرير' },
];

function validSection(value: string | null): value is WorkspaceSection {
  return sections.some(({ id }) => id === value);
}

function currentSection(pathname: string, search: string, initialSection?: WorkspaceSection): WorkspaceSection {
  if (initialSection) return initialSection;
  const requested = new URLSearchParams(search).get('section');
  if (validSection(requested)) return requested;
  if (pathname === '/report') return 'report';
  if (pathname === '/results') return 'findings';
  return 'overview';
}

function analysisLabel(evidence: Evidence): string | null {
  if (evidence.kind === 'image') return 'استخراج بيانات EXIF';
  if (evidence.kind === 'log') return 'تحليل سجل Apache';
  if (evidence.kind === 'python') return 'فحص Python الساكن';
  if (evidence.kind === 'code') return 'فحص أمان الكود باستخدام Semgrep وGitleaks';
  return null;
}

function evidenceFindingCount(caseResult: CaseResult, evidenceId: string): number {
  const localCount = caseResult.findings.filter((finding) => finding.evidenceId === evidenceId).length;
  const scan = caseResult.codeSecurityScans?.find((item) => item.evidenceId === evidenceId)?.result;
  return localCount + (scan?.linked_findings.length ?? 0) + (scan?.secrets_findings.length ?? 0);
}

function totalFindingCount(caseResult: CaseResult): number {
  return caseResult.findings.length + (caseResult.codeSecurityScans ?? []).reduce((sum, scan) =>
    sum + (scan.result?.linked_findings.length ?? 0) + (scan.result?.secrets_findings.length ?? 0), 0);
}

function CaseOverview({ caseResult, onNavigate }: {
  caseResult: CaseResult;
  onNavigate: (section: WorkspaceSection) => void;
}) {
  const actions = [...(caseResult.actions ?? [])].sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 5);
  const indicatorCount = caseResult.findings.length + (caseResult.codeSecurityScans ?? []).reduce((sum, scan) =>
    sum + (scan.result?.linked_findings.length ?? 0) + (scan.result?.secrets_findings.length ?? 0), 0);
  const completedCount = (caseResult.analysisRuns ?? []).filter((run) => run.status === 'completed').length;
  return (
    <section className="workspace-panel case-overview" aria-labelledby="case-overview-title">
      <div className="case-overview-intro">
        <div>
          <p className="eyebrow">ملخص القضية</p>
          <h2 id="case-overview-title">{caseResult.caseName || caseResult.caseReference}</h2>
          {caseResult.caseDescription && <p>{caseResult.caseDescription}</p>}
        </div>
        <dl className="case-facts">
          <div><dt>المرجع</dt><dd><bdi dir="auto">{caseResult.caseReference}</bdi></dd></div>
          <div><dt>المحلل</dt><dd>{caseResult.analystName || 'غير محدد'}</dd></div>
          <div><dt>تاريخ الإنشاء</dt><dd>{caseResult.createdAt ? new Date(caseResult.createdAt).toLocaleString('ar-SA-u-nu-latn') : 'غير متاح'}</dd></div>
        </dl>
      </div>
      <div className="workspace-metrics">
        <div><strong>{caseResult.evidence.length.toLocaleString('en-US')}</strong><span>أدلة مسجلة</span></div>
        <div><strong>{completedCount.toLocaleString('en-US')}</strong><span>تحليلات مكتملة</span></div>
        <div><strong>{indicatorCount.toLocaleString('en-US')}</strong><span>مؤشرات متاحة</span></div>
      </div>
      <div className="workspace-next-actions">
        <button type="button" className="button button-primary" onClick={() => onNavigate('analysis')}>اختر تحليلًا لبدئه</button>
        <button type="button" className="button button-secondary" onClick={() => onNavigate('evidence')}>راجع الأدلة المسجلة</button>
        <Link to="/report" className="button button-secondary">معاينة التقرير</Link>
      </div>
      <section className="recent-actions" aria-labelledby="recent-actions-title">
        <h3 id="recent-actions-title">آخر الإجراءات</h3>
        {actions.length ? <ol>{actions.map((action) => (
          <li key={action.id}>
            <span>{action.description}</span>
            <time dateTime={action.timestamp}>{new Date(action.timestamp).toLocaleString('ar-SA-u-nu-latn')}</time>
          </li>
        ))}</ol> : <p>تظهر هنا إجراءات القضية التي يسجلها التطبيق.</p>}
      </section>
      <p className="action-log-note">سجل الإجراءات يوثّق التفاعلات داخل التطبيق، ولا يُعد سلسلة حيازة قانونية.</p>
    </section>
  );
}

function EvidenceSection({ caseResult }: { caseResult: CaseResult }) {
  return (
    <section className="workspace-panel" aria-labelledby="case-evidence-title">
      <header className="workspace-section-heading">
        <div><p className="eyebrow">الملفات المسجلة</p><h2 id="case-evidence-title">الأدلة</h2></div>
        <span>{caseResult.evidence.length.toLocaleString('en-US')} أدلة</span>
      </header>
      {caseResult.evidence.length ? <div className="evidence-list">
        {caseResult.evidence.map((evidence) => (
          <EvidenceCard key={evidence.id} evidence={evidence} findingCount={evidenceFindingCount(caseResult, evidence.id)} />
        ))}
      </div> : <p className="empty-state">لم تُسجّل أدلة في هذه القضية.</p>}
      <details className="case-action-details">
        <summary>سجل الإجراءات</summary>
        <p className="action-log-note">هذا سجل لإجراءات التطبيق، وليس سجل سلسلة حيازة قانونيًا.</p>
        <ol>
          {[...(caseResult.actions ?? [])].sort((a, b) => a.timestamp.localeCompare(b.timestamp)).map((action) => (
            <li key={action.id}>
              <span>{action.description}</span>
              <time dateTime={action.timestamp}>{new Date(action.timestamp).toLocaleString('ar-SA-u-nu-latn')}</time>
            </li>
          ))}
        </ol>
      </details>
    </section>
  );
}

function AnalysisSection({ caseResult, onRun, busyEvidenceId, stage, error }: {
  caseResult: CaseResult;
  onRun: (evidenceId: string) => void;
  busyEvidenceId: string | null;
  stage: AnalysisStage | null;
  error: string;
}) {
  return (
    <section className="workspace-panel" aria-labelledby="case-analysis-title">
      <header className="workspace-section-heading">
        <div><p className="eyebrow">التحليل حسب الدليل</p><h2 id="case-analysis-title">اختر الفحص يدويًا</h2></div>
      </header>
      <p className="workspace-intro">إضافة الملفات لا تشغّل التحليل. ابدأ كل فحص من الزر المقابل؛ تظهر المؤشرات بعد اكتمال الأداة فقط.</p>
      {error && <p className="form-error" role="alert">{error}</p>}
      {busyEvidenceId && stage && <ProcessingProgress stage={stage} />}
      <div className="analysis-evidence-list">
        {caseResult.evidence.map((evidence) => {
          const label = analysisLabel(evidence);
          const running = busyEvidenceId === evidence.id;
          const lastRun = [...(caseResult.analysisRuns ?? [])].reverse().find((run) => run.evidenceId === evidence.id);
          return (
            <article className="analysis-evidence-item" key={evidence.id}>
              <div className="analysis-evidence-header">
                <div>
                  <h3><bdi dir="ltr">{evidence.filename}</bdi></h3>
                  <p>{label ?? 'التوثيق فقط؛ لا يتوفر فحص لهذا النوع.'}</p>
                </div>
                <button type="button" className="button button-secondary" disabled={!label || Boolean(busyEvidenceId)}
                  onClick={() => onRun(evidence.id)}>
                  {running ? 'جارٍ الفحص…' : lastRun?.status === 'completed' ? 'إعادة التحليل' : 'ابدأ التحليل'}
                </button>
              </div>
              {evidence.analysisStatus && <p className="muted">{evidence.analysisStatus}</p>}
              {lastRun?.status === 'failed' && lastRun.error && <p className="form-error">{lastRun.error}</p>}
              {lastRun?.summary && <p>{lastRun.summary}</p>}
            </article>
          );
        })}
      </div>
    </section>
  );
}

function FindingsSection({ caseResult }: { caseResult: CaseResult }) {
  const scans = caseResult.codeSecurityScans ?? [];
  const hasResults = caseResult.findings.length > 0 || scans.some((scan) => scan.result);
  return (
    <section className="workspace-panel" aria-labelledby="case-findings-title">
      <header className="workspace-section-heading">
        <div><p className="eyebrow">المخرجات الفعلية</p><h2 id="case-findings-title">النتائج</h2></div>
      </header>
      {caseResult.findings.length ? <div className="findings-list">
        {caseResult.findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}
      </div> : <p className="empty-state">لا توجد مؤشرات من التحليلات المحلية المكتملة.</p>}
      {scans.map((scan) => (
        <section className="case-code-results" key={scan.evidenceId} aria-label={`نتائج فحص ${scan.filename}`}>
          <h3>فحص أمان الكود: <bdi dir="ltr">{scan.filename}</bdi></h3>
          {scan.result
            ? <ComplianceReport result={scan.result} zipName={scan.filename} scannedAt={scan.scannedAt} />
            : <p className={scan.status === 'failed' ? 'form-error' : 'empty-state'}>{scan.error || 'لم تُسجّل نتيجة فحص أمان الكود.'}</p>}
        </section>
      ))}
      {!hasResults && <div className="workspace-empty-action">
        <p>لا تظهر النتائج إلا بعد تشغيل تحليل يدوي. يمكنك بدءه من قسم التحليل.</p>
        <Link to="/case?section=analysis" className="button button-primary">انتقل إلى التحليل</Link>
      </div>}
      {hasResults && <p className="results-caveat">المؤشرات للمراجعة، ولا تثبت وقوع اختراق أو تحدد هوية فاعل.</p>}
    </section>
  );
}

const demoDescriptions: Record<string, string> = {
  'evidence-photo-exif.png': 'صورة تحتوي بيانات EXIF',
  'web-attack-scenario.log': 'سجل Apache يحتوي سيناريو هجوم',
  'vulnerable-project-sample.zip': 'مشروع كود يحتوي على ثغرات',
};

function DemoFilePicker({ caseResult, busy, hasSavedCases, onAnalyze, onCaseReport, onRestorePreviousCase }: {
  caseResult: CaseResult;
  busy: boolean;
  hasSavedCases: boolean;
  onAnalyze: (evidenceId: string) => void;
  onCaseReport: () => void;
  onRestorePreviousCase: () => void;
}) {
  const demoFiles = caseResult.evidence.filter((item) => item.filename in demoDescriptions);
  return (
    <main className="demo-workspace" dir="rtl">
      <header className="demo-workspace-header">
        <div>
          <h1>اختر ملفًا لتحليله</h1>
          {hasSavedCases && <button type="button" className="text-button" onClick={onRestorePreviousCase}>العودة للجلسة السابقة</button>}
        </div>
        <DemoButton label="إعادة ضبط الديمو" className="text-button" disabled={busy} confirmReset />
      </header>
      <div className="demo-file-list">
        {demoFiles.map((evidence) => (
          <article className="demo-file-card" key={evidence.id}>
            <div className="demo-file-icon" aria-hidden="true">
              {evidence.kind === 'image' ? 'IMG' : evidence.kind === 'log' ? 'LOG' : 'ZIP'}
            </div>
            <div className="demo-file-copy">
              <h2><bdi dir="ltr">{evidence.filename}</bdi></h2>
              <p>{demoDescriptions[evidence.filename]}</p>
            </div>
            <button type="button" className="button button-primary" disabled={busy} onClick={() => onAnalyze(evidence.id)}>
              حلّل هذا الملف
            </button>
          </article>
        ))}
      </div>
      {(caseResult.analysisRuns ?? []).length > 0 && (
        <div className="demo-case-report-action">
          <p>يمكنك جمع نتائج التحليلات التي شغّلتها فقط في تقرير القضية.</p>
          <button type="button" className="button button-secondary" onClick={onCaseReport}>
            تقرير القضية
          </button>
        </div>
      )}
    </main>
  );
}

function DemoHashResult({ evidence }: { evidence: Evidence }) {
  const integrity = integrityLabels[evidence.integrityStatus];
  return (
    <section className="demo-result-section" aria-labelledby="demo-integrity-title">
      <h3 id="demo-integrity-title">البصمتان وحالة التحقق</h3>
      <dl className="demo-hash-grid">
        <div>
          <dt>قبل التحليل · SHA-256</dt>
          <dd>{evidence.preAnalysisHash
            ? <><code dir="ltr">{evidence.preAnalysisHash.sha256}</code><time dateTime={evidence.preAnalysisHash.calculatedAt}>{new Date(evidence.preAnalysisHash.calculatedAt).toLocaleString('ar-SA-u-nu-latn')}</time></>
            : 'غير متاحة'}</dd>
        </div>
        <div>
          <dt>بعد التحليل · SHA-256</dt>
          <dd>{evidence.postAnalysisHash
            ? <><code dir="ltr">{evidence.postAnalysisHash.sha256}</code><time dateTime={evidence.postAnalysisHash.calculatedAt}>{new Date(evidence.postAnalysisHash.calculatedAt).toLocaleString('ar-SA-u-nu-latn')}</time></>
            : 'غير متاحة'}</dd>
        </div>
      </dl>
      <div className="integrity-status" data-status={evidence.integrityStatus}>
        <span className="status-dot" aria-hidden="true" />
        <div><strong>حالة التحقق: {integrity.title}</strong><p>{integrity.description}</p></div>
      </div>
    </section>
  );
}

function DemoEvidenceResult({ caseResult, evidence, busy, stage, error, onAnalyze, onBack, onReport }: {
  caseResult: CaseResult;
  evidence: Evidence;
  busy: boolean;
  stage: AnalysisStage | null;
  error: string;
  onAnalyze: () => void;
  onBack: () => void;
  onReport: () => void;
}) {
  const hasAttempted = (caseResult.analysisRuns ?? []).some((run) => run.evidenceId === evidence.id);
  const findings = caseResult.findings.filter((finding) => finding.evidenceId === evidence.id);
  const scan = caseResult.codeSecurityScans?.find((item) => item.evidenceId === evidence.id);
  const metadata = Object.entries(evidence.metadata ?? {});

  return (
    <main className="demo-workspace" dir="rtl">
      <button type="button" className="text-button demo-back-button" disabled={busy} onClick={onBack}>رجوع للملفات</button>
      <header className="demo-result-header">
        <p className="eyebrow">نتيجة الملف</p>
        <h1><bdi dir="ltr">{evidence.filename}</bdi></h1>
        <p>{demoDescriptions[evidence.filename]}</p>
      </header>

      {busy && stage && <ProcessingProgress stage={stage} />}
      {!hasAttempted && !busy && (
        <section className="demo-result-section">
          <p>ابدأ التحليل لعرض بصمات الملف ونتيجته.</p>
          <button type="button" className="button button-primary" onClick={onAnalyze}>حلّل هذا الملف</button>
        </section>
      )}
      {error && <p className="form-error" role="alert">{error}</p>}

      {hasAttempted && <>
        {(evidence.error || (evidence.kind !== 'image' && evidence.kind !== 'code' && evidence.analysisStatus)) && (
          <p className={evidence.error ? 'form-error' : 'muted'}>{evidence.error ?? evidence.analysisStatus}</p>
        )}
        <DemoHashResult evidence={evidence} />
        {evidence.kind === 'image' && (
          <section className="demo-result-section" aria-labelledby="demo-exif-title">
            <h3 id="demo-exif-title">بيانات EXIF</h3>
            {metadata.length ? <dl className="detail-grid">
              {metadata.map(([key, value]) => (
                <div key={key}><dt>{metadataLabel(key)}</dt><dd dir="auto">{String(value)}</dd></div>
              ))}
            </dl> : <p>{evidence.metadataStatus || 'لم تُسجّل بيانات EXIF مدعومة.'}</p>}
          </section>
        )}
        {evidence.kind !== 'image' && evidence.kind !== 'code' && (
          <section className="demo-result-section" aria-labelledby="demo-findings-title">
            <h3 id="demo-findings-title">المؤشرات المكتشفة</h3>
            {findings.length
              ? <div className="findings-list">{findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}</div>
              : <p>لم تُسجّل مؤشرات في هذا التحليل.</p>}
          </section>
        )}
        {evidence.kind === 'code' && (
          <section className="demo-result-section" aria-labelledby="demo-code-title">
            <h3 id="demo-code-title">نتيجة فحص أمان الكود</h3>
            {scan?.result
              ? <ComplianceReport result={scan.result} zipName={scan.filename} scannedAt={scan.scannedAt} />
              : <p className={scan?.status === 'failed' ? 'form-error' : 'muted'}>{scan?.error || 'لا تتوفر نتيجة للفحص.'}</p>}
          </section>
        )}
        <button type="button" className="button button-secondary" onClick={onReport}>عرض التقرير</button>
      </>}
    </main>
  );
}

function SingleFileWorkspace({ caseResult, evidence, busy, stage, error, onAnalyze }: {
  caseResult: CaseResult;
  evidence: Evidence;
  busy: boolean;
  stage: AnalysisStage | null;
  error: string;
  onAnalyze: () => void;
}) {
  const attempted = (caseResult.analysisRuns ?? []).some((run) => run.evidenceId === evidence.id);
  const findings = caseResult.findings.filter((finding) => finding.evidenceId === evidence.id);
  const scan = caseResult.codeSecurityScans?.find((item) => item.evidenceId === evidence.id);
  const label = analysisLabel(evidence);

  return (
    <main className="case-workspace single-file-workspace" dir="rtl">
      <header className="workspace-header">
        <div className="workspace-header-main">
          <p className="eyebrow">تحليل ملف منفرد</p>
          <h1><bdi dir="ltr">{evidence.filename}</bdi></h1>
          <p>مساحة مؤقتة في الذاكرة؛ لم تُنشأ قضية ولم تُحفظ البيانات بعد إغلاق الجلسة.</p>
        </div>
      </header>
      <section className="workspace-panel">
        <EvidenceCard evidence={evidence} findingCount={evidenceFindingCount(caseResult, evidence.id)} />
        <div className="single-file-analysis panel">
          <div>
            <p className="eyebrow">تشغيل يدوي</p>
            <h2>{label ?? 'التوثيق فقط'}</h2>
            <p className="muted">لن يبدأ الفحص إلا عند اختيارك الزر أدناه.</p>
          </div>
          <button type="button" className="button button-primary" disabled={!label || busy} onClick={onAnalyze}>
            {busy ? 'جارٍ التحليل…' : attempted ? 'إعادة التحليل' : 'ابدأ التحليل'}
          </button>
          {busy && stage && <ProcessingProgress stage={stage} />}
          {error && <p className="form-error" role="alert">{error}</p>}
          {!busy && evidence.analysisStatus && <p className={evidence.error ? 'form-error' : 'muted'}>{evidence.error ?? evidence.analysisStatus}</p>}
        </div>
        {attempted && <>
          {findings.length
            ? <section className="findings-section" aria-labelledby="single-file-findings">
              <h2 id="single-file-findings">نتائج هذا الملف</h2>
              <div className="findings-list">{findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}</div>
            </section>
            : evidence.kind !== 'image' && evidence.kind !== 'code' && <section className="demo-result-section"><h3>نتائج هذا الملف</h3><p>لم تُسجّل مؤشرات في هذا التحليل.</p></section>}
          {evidence.kind === 'code' && <section className="case-code-results">
            <h3>فحص أمان الكود</h3>
            {scan?.result
              ? <ComplianceReport result={scan.result} zipName={scan.filename} scannedAt={scan.scannedAt} />
              : <p className={scan?.status === 'failed' ? 'form-error' : 'muted'}>{scan?.error || 'لم تُسجّل نتيجة فحص أمان الكود.'}</p>}
          </section>}
        </>}
        {!attempted && !label && <p className="empty-state">لا يتوفر تحليل آلي لهذا النوع؛ يمكنك مراجعة بيانات الملف وإصدار تقرير توثيقي.</p>}
        <div className="workspace-next-actions">
          <Link to="/case?section=report" className="button button-secondary">عرض تقرير هذا الملف</Link>
          <Link to="/intake/file" className="text-button">تحليل ملف آخر</Link>
        </div>
      </section>
    </main>
  );
}

export default function Results({ initialSection }: { initialSection?: WorkspaceSection } = {}) {
  const { caseResult, setCaseResult, savedCaseResults, setSavedCaseResults } = useCase();
  const location = useLocation();
  const navigate = useNavigate();
  const section = currentSection(location.pathname, location.search, initialSection);
  const [busyEvidenceId, setBusyEvidenceId] = useState<string | null>(null);
  const [stage, setStage] = useState<AnalysisStage | null>(null);
  const [analysisError, setAnalysisError] = useState('');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  if (!caseResult) return <Navigate to="/intake" replace />;
  const activeCase = caseResult;

  function navigateSection(next: WorkspaceSection) {
    navigate(`/case?section=${next}`);
  }

  function moveTab(event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const nextIndex = event.key === 'Home' ? 0 : event.key === 'End' ? sections.length - 1
      : (currentIndex + (event.key === 'ArrowLeft' ? 1 : -1) + sections.length) % sections.length;
    navigateSection(sections[nextIndex].id);
    tabRefs.current[nextIndex]?.focus();
  }

  async function handleAnalysis(evidenceId: string) {
    if (busyEvidenceId) return;
    setBusyEvidenceId(evidenceId);
    setAnalysisError('');
    setStage('pre-hash');
    try {
      const output = await runEvidenceAnalysis(activeCase, evidenceId, setStage);
      setCaseResult(output.caseResult);
      if (output.error) setAnalysisError(output.error);
    } catch (cause) {
      setAnalysisError(cause instanceof Error ? cause.message : 'تعذر تشغيل التحليل.');
    } finally {
      setBusyEvidenceId(null);
      setStage(null);
    }
  }

  if (caseResult.isSingleFile) {
    const evidence = caseResult.evidence[0];
    if (!evidence) return <Navigate to="/intake/file" replace />;
    if (section === 'report') {
      return (
        <main className="case-workspace single-file-workspace" dir="rtl">
          <div className="demo-report-actions">
            <button type="button" className="text-button" onClick={() => navigate('/case')}>رجوع إلى نتيجة الملف</button>
          </div>
          <Report embedded />
        </main>
      );
    }
    return <SingleFileWorkspace
      caseResult={caseResult}
      evidence={evidence}
      busy={busyEvidenceId === evidence.id}
      stage={stage}
      error={busyEvidenceId === evidence.id ? '' : analysisError}
      onAnalyze={() => { void handleAnalysis(evidence.id); }}
    />;
  }

  if (caseResult.isDemo) {
    const params = new URLSearchParams(location.search);
    const selectedId = params.get('evidenceId');
    const selectedEvidence = caseResult.evidence.find((item) => item.id === selectedId);
    const ranEvidenceIds = [...new Set((caseResult.analysisRuns ?? []).map((run) => run.evidenceId))];
    const selectedHasAttempted = selectedEvidence
      && (caseResult.analysisRuns ?? []).some((run) => run.evidenceId === selectedEvidence.id);
    const showReport = params.get('demoView') === 'report' && Boolean(selectedHasAttempted);
    const showCaseReport = params.get('demoView') === 'case-report' && ranEvidenceIds.length > 0;
    if (showCaseReport) {
      return (
        <main className="demo-workspace demo-report-workspace" dir="rtl">
          <div className="demo-report-actions">
            <button type="button" className="text-button" onClick={() => navigate('/case')}>رجوع للملفات</button>
          </div>
          <Report embedded analysisEvidenceIds={ranEvidenceIds} />
        </main>
      );
    }
    if (showReport && selectedEvidence) {
      return (
        <main className="demo-workspace demo-report-workspace" dir="rtl">
          <div className="demo-report-actions">
            <button type="button" className="text-button" onClick={() => navigate(`/case?evidenceId=${selectedEvidence.id}`)}>
              رجوع للنتيجة
            </button>
            <button type="button" className="text-button" onClick={() => navigate('/case')}>رجوع للملفات</button>
          </div>
          <Report embedded evidenceId={selectedEvidence.id} />
        </main>
      );
    }
    if (selectedEvidence) {
      return (
        <DemoEvidenceResult
          caseResult={caseResult}
          evidence={selectedEvidence}
          busy={busyEvidenceId === selectedEvidence.id}
          stage={stage}
          error={busyEvidenceId === selectedEvidence.id ? '' : analysisError}
          onAnalyze={() => handleAnalysis(selectedEvidence.id)}
          onBack={() => navigate('/case')}
          onReport={() => navigate(`/case?evidenceId=${selectedEvidence.id}&demoView=report`)}
        />
      );
    }
    const previousCase = savedCaseResults[savedCaseResults.length - 1];
    return <DemoFilePicker
      caseResult={caseResult}
      busy={Boolean(busyEvidenceId)}
      hasSavedCases={savedCaseResults.length > 0}
      onCaseReport={() => navigate('/case?demoView=case-report')}
      onRestorePreviousCase={() => {
        if (!previousCase) return;
        setSavedCaseResults(savedCaseResults.slice(0, -1));
        setCaseResult(previousCase);
        navigate(previousCase.isSingleFile ? '/case' : '/case?section=overview');
      }}
      onAnalyze={(evidenceId) => {
        navigate(`/case?evidenceId=${evidenceId}`);
        void handleAnalysis(evidenceId);
      }}
    />;
  }

  return (
    <main className="case-workspace" dir="rtl">
      <header className="workspace-header">
        <div className="workspace-header-main">
          <p className="eyebrow">مساحة التحقيق</p>
          <h1>{caseResult.caseName || caseResult.caseReference}</h1>
          <p>المرجع: <bdi dir="auto">{caseResult.caseReference}</bdi></p>
        </div>
        <div className="workspace-header-actions">
          {caseResult.isDemo && <span className="demo-badge">بيانات تدريبية اصطناعية</span>}
          {caseResult.isDemo && <DemoButton label="إعادة ضبط الديمو" className="button button-secondary" confirmReset />}
        </div>
      </header>
      <div className="workspace-tabs" role="tablist" aria-label="أقسام القضية">
        {sections.map(({ id, label }, index) => (
          <button key={id} ref={(element) => { tabRefs.current[index] = element; }}
            id={`workspace-tab-${id}`} type="button" role="tab" aria-controls="workspace-panel"
            aria-selected={section === id} tabIndex={section === id ? 0 : -1}
            onClick={() => navigateSection(id)} onKeyDown={(event) => moveTab(event, index)}>
            {label}
            {id === 'evidence' && <span>{caseResult.evidence.length.toLocaleString('en-US')}</span>}
            {id === 'findings' && <span>{totalFindingCount(caseResult).toLocaleString('en-US')}</span>}
          </button>
        ))}
      </div>
      {caseResult.isDemo && <p className="demo-ready-note" role="status">
        تم تجهيز القضية والأدلة. اختر أحد الملفات وابدأ التحليل لاستعراض النتائج.
      </p>}
      <div id="workspace-panel" className="workspace-content" role="tabpanel" aria-labelledby={`workspace-tab-${section}`}>
        {section === 'overview' && <CaseOverview caseResult={caseResult} onNavigate={navigateSection} />}
        {section === 'evidence' && <EvidenceSection caseResult={caseResult} />}
        {section === 'analysis' && <AnalysisSection caseResult={caseResult} onRun={handleAnalysis} busyEvidenceId={busyEvidenceId} stage={stage} error={analysisError} />}
        {section === 'findings' && <FindingsSection caseResult={caseResult} />}
        {section === 'report' && <Report embedded />}
      </div>
      <div className="workspace-footer-actions">
        <Link to="/intake" className="text-button">إنشاء قضية أخرى</Link>
      </div>
    </main>
  );
}
