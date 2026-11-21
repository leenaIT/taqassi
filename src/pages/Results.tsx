import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import ComplianceReport from '../components/compliance/ComplianceReport';
import DemoButton from '../components/DemoButton';
import EvidenceCard from '../components/EvidenceCard';
import FindingCard from '../components/FindingCard';
import ProcessingProgress from '../components/ProcessingProgress';
import { useCase } from '../context/CaseContext';
import { runEvidenceAnalysis } from '../services/analyzeCase';
import type { AnalysisStage, CaseResult, Evidence } from '../types/analysis';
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
  const codeScan = caseResult.codeSecurityScans?.find((scan) => scan.evidenceId === evidenceId)?.result;
  return localCount + (codeScan?.linked_findings.length ?? 0) + (codeScan?.secrets_findings.length ?? 0);
}

function analysisCount(caseResult: CaseResult): number {
  return (caseResult.analysisRuns ?? []).filter((run) => run.status === 'completed').length;
}

function CaseOverview({ caseResult, onNavigate }: {
  caseResult: CaseResult;
  onNavigate: (section: WorkspaceSection) => void;
}) {
  const recentActions = [...(caseResult.actions ?? [])].sort((left, right) =>
    right.timestamp.localeCompare(left.timestamp)).slice(0, 5);
  const findingCount = caseResult.findings.length
    + (caseResult.codeSecurityScans ?? []).reduce((count, scan) =>
      count + (scan.result?.linked_findings.length ?? 0) + (scan.result?.secrets_findings.length ?? 0), 0);

  return (
    <section aria-labelledby="case-overview-title" className="workspace-panel case-overview">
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
        <div><strong>{analysisCount(caseResult).toLocaleString('en-US')}</strong><span>تحليلات مكتملة</span></div>
        <div><strong>{findingCount.toLocaleString('en-US')}</strong><span>مؤشرات متاحة</span></div>
      </div>
      <div className="workspace-next-actions">
        <button type="button" className="button button-primary" onClick={() => onNavigate('analysis')}>اختر تحليلًا لبدئه</button>
        <button type="button" className="button button-secondary" onClick={() => onNavigate('evidence')}>راجع الأدلة المسجلة</button>
        <Link to="/report" className="button button-secondary">معاينة التقرير</Link>
      </div>
      <section className="recent-actions" aria-labelledby="recent-actions-title">
        <h3 id="recent-actions-title">آخر الإجراءات</h3>
        {recentActions.length ? (
          <ol>
            {recentActions.map((action) => (
              <li key={action.id}>
                <span>{action.description}</span>
                <time dateTime={action.timestamp}>{new Date(action.timestamp).toLocaleString('ar-SA-u-nu-latn')}</time>
              </li>
            ))}
          </ol>
        ) : <p>تظهر هنا إجراءات القضية التي يسجلها التطبيق.</p>}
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
      {caseResult.evidence.length ? (
        <div className="evidence-list">
          {caseResult.evidence.map((evidence) => (
            <EvidenceCard key={evidence.id} evidence={evidence} findingCount={evidenceFindingCount(caseResult, evidence.id)} />
          ))}
        </div>
      ) : <p className="empty-state">لم تُسجّل أدلة في هذه القضية.</p>}
      <details className="case-action-details">
        <summary>سجل الإجراءات</summary>
        <p className="action-log-note">هذا سجل لإجراءات التطبيق، وليس سجل سلسلة حيازة قانونيًا.</p>
        {(caseResult.actions ?? []).length ? (
          <ol>
            {[...(caseResult.actions ?? [])].sort((left, right) => left.timestamp.localeCompare(right.timestamp)).map((action) => (
              <li key={action.id}>
                <span>{action.description}</span>
                <time dateTime={action.timestamp}>{new Date(action.timestamp).toLocaleString('ar-SA-u-nu-latn')}</time>
              </li>
            ))}
          </ol>
        ) : <p>لا توجد إجراءات مسجلة.</p>}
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
                  {running ? 'جارٍ الفحص…' : lastRun?.status === 'completed' ? 'إعادة الفحص' : 'ابدأ الفحص'}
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
  const codeScans = caseResult.codeSecurityScans ?? [];
  const hasResults = caseResult.findings.length > 0 || codeScans.some((scan) => scan.result);
  return (
    <section className="workspace-panel" aria-labelledby="case-findings-title">
      <header className="workspace-section-heading">
        <div><p className="eyebrow">المخرجات الفعلية</p><h2 id="case-findings-title">النتائج</h2></div>
      </header>
      {caseResult.findings.length > 0 ? (
        <div className="findings-list">
          {caseResult.findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}
        </div>
      ) : <p className="empty-state">لا توجد مؤشرات من التحليلات المحلية المكتملة.</p>}
      {codeScans.map((scan) => (
        <section className="case-code-results" key={scan.evidenceId} aria-label={`نتائج فحص ${scan.filename}`}>
          <h3>فحص أمان الكود: <bdi dir="ltr">{scan.filename}</bdi></h3>
          {scan.result ? (
            <ComplianceReport result={scan.result} zipName={scan.filename} scannedAt={scan.scannedAt} />
          ) : (
            <p className={scan.status === 'failed' ? 'form-error' : 'empty-state'}>
              {scan.error || 'لم تُسجّل نتيجة فحص أمان الكود.'}
            </p>
          )}
        </section>
      ))}
      {!hasResults && (
        <div className="workspace-empty-action">
          <p>لا تظهر النتائج إلا بعد تشغيل تحليل يدوي. يمكنك بدءه من قسم التحليل.</p>
          <Link to="/case?section=analysis" className="button button-primary">انتقل إلى التحليل</Link>
        </div>
      )}
      {hasResults && <p className="results-caveat">المؤشرات للمراجعة، ولا تثبت وقوع اختراق أو تحدد هوية فاعل.</p>}
    </section>
  );
}

export default function Results({ initialSection }: { initialSection?: WorkspaceSection } = {}) {
  const { caseResult, setCaseResult } = useCase();
  const location = useLocation();
  const navigate = useNavigate();
  const [section, setSection] = useState<WorkspaceSection>(() =>
    currentSection(location.pathname, location.search, initialSection));
  const [busyEvidenceId, setBusyEvidenceId] = useState<string | null>(null);
  const [stage, setStage] = useState<AnalysisStage | null>(null);
  const [analysisError, setAnalysisError] = useState('');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    setSection(currentSection(location.pathname, location.search, initialSection));
  }, [initialSection, location.pathname, location.search]);

  if (!caseResult) return <Navigate to="/intake" replace />;

  function navigateSection(next: WorkspaceSection) {
    setSection(next);
    navigate(`/case?section=${next}`);
  }

  function moveTab(event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const nextIndex = event.key === 'Home' ? 0 : event.key === 'End' ? sections.length - 1
      : (currentIndex + (event.key === 'ArrowRight' ? 1 : -1) + sections.length) % sections.length;
    navigateSection(sections[nextIndex].id);
    tabRefs.current[nextIndex]?.focus();
  }

  async function handleAnalysis(evidenceId: string) {
    if (!caseResult || busyEvidenceId) return;
    setBusyEvidenceId(evidenceId);
    setAnalysisError('');
    setStage('pre-hash');
    try {
      const output = await runEvidenceAnalysis(caseResult, evidenceId, setStage);
      setCaseResult(output.caseResult);
      if (output.error) setAnalysisError(output.error);
    } catch (cause) {
      setAnalysisError(cause instanceof Error ? cause.message : 'تعذر تشغيل التحليل.');
    } finally {
      setBusyEvidenceId(null);
      setStage(null);
    }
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
          {caseResult.isDemo && <DemoButton label="إعادة ضبط الديمو" className="button button-secondary" />}
        </div>
      </header>

      <div className="workspace-tabs" role="tablist" aria-label="أقسام القضية">
        {sections.map(({ id, label }, index) => (
          <button
            key={id}
            ref={(element) => { tabRefs.current[index] = element; }}
            id={`workspace-tab-${id}`}
            type="button"
            role="tab"
            aria-controls="workspace-panel"
            aria-selected={section === id}
            tabIndex={section === id ? 0 : -1}
            onClick={() => navigateSection(id)}
            onKeyDown={(event) => moveTab(event, index)}
          >
            {label}
            {id === 'evidence' && <span>{caseResult.evidence.length.toLocaleString('en-US')}</span>}
            {id === 'findings' && <span>{caseResult.findings.length.toLocaleString('en-US')}</span>}
          </button>
        ))}
      </div>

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
