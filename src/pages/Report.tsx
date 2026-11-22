import { useState } from 'react';
import { Link, Navigate } from 'react-router-dom';
import ComplianceReport from '../components/compliance/ComplianceReport';
import { useCase } from '../context/CaseContext';
import {
  evidenceType,
  formatSize,
  integrityLabels,
  referenceLabels,
  severityLabels,
} from '../utils/evidenceDisplay';
import { metadataLabel } from '../utils/metadataLabels';
import { buildReportSummary } from '../utils/reportSummary';
import type { CaseAnalysisKind, CaseAnalysisRun, CaseResult, Evidence, Finding, HashSnapshot } from '../types/analysis';
import taqassiLogo from '../../attached_assets/Logo_Edit_With_Background_Removal_(2)_1795276104822.png';

function formatNumber(value: number): string {
  return value.toLocaleString('en-US');
}

function formatHashTime(timestamp: string): string {
  return new Date(timestamp).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    fractionalSecondDigits: 3,
    hourCycle: 'h23',
  });
}

function formatLines(lines?: number[]): string {
  if (!lines?.length) return '—';
  const ordered = [...new Set(lines)].sort((left, right) => left - right);
  const visible = ordered.slice(0, 10).map(formatNumber).join('، ');
  const remaining = ordered.length - 10;
  return remaining > 0 ? `${visible}، و ${formatNumber(remaining)} أخرى` : visible;
}

function ReportHash({ label, snapshot }: { label: string; snapshot?: HashSnapshot }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        {snapshot ? (
          <>
            <code dir="ltr">{snapshot.sha256}</code>
            <time dateTime={snapshot.calculatedAt}>{formatHashTime(snapshot.calculatedAt)}</time>
          </>
        ) : 'غير متاح'}
      </dd>
    </div>
  );
}

function integritySummary(evidence: Evidence[]): string {
  if (!evidence.length) return 'لا توجد أدلة مرفقة.';
  const issues = evidence.flatMap((item) => {
    const itemIssues: string[] = [];
    if (item.preAnalysisHash && !item.postAnalysisHash) {
      itemIssues.push(`${item.filename} (لم تُجر مقارنة السلامة بعد)`);
    } else if (item.integrityStatus !== 'verified') {
      itemIssues.push(`${item.filename} (${integrityLabels[item.integrityStatus].title})`);
    }
    if (item.expectedHash && item.hashVerification !== 'match') {
      const comparison = referenceLabels[item.hashVerification ?? 'unverified'];
      itemIssues.push(`${item.filename} (مقارنة البصمة المرجعية: ${comparison})`);
    }
    return itemIssues;
  });
  return issues.length ? `تحتاج إلى مراجعة: ${issues.join('؛ ')}` : 'كل الأدلة متحققة السلامة.';
}

function extensionMatchLabel(match: Evidence['extensionMatch']): string {
  if (match === true) return 'متوافق';
  if (match === false) return 'غير متوافق';
  return 'غير حاسمة';
}

function FindingEvidence({ finding }: { finding: Finding }) {
  const { snippet, sourceIp, count, timeframe } = finding.evidence;
  if (!snippet && !sourceIp && count === undefined && !timeframe) return null;

  return (
    <div className="report-finding-evidence">
      {snippet && <code dir="ltr">{snippet}</code>}
      <div className="report-finding-evidence-meta">
        {sourceIp && <span>المصدر: <bdi dir="ltr">{sourceIp}</bdi></span>}
        {count !== undefined && <span>العدد: {formatNumber(count)}</span>}
        {timeframe && <span>المدة: {timeframe}</span>}
      </div>
    </div>
  );
}

function EvidenceTable({ evidence }: { evidence: Evidence[] }) {
  return (
    <div className="report-table-wrap">
      <table className="report-table report-evidence-table">
        <thead>
          <tr>
            <th scope="col">الملف</th>
            <th scope="col">النوع</th>
            <th scope="col">التوقيع</th>
            <th scope="col">مطابقة الامتداد</th>
            <th scope="col">الحجم</th>
            <th scope="col">السلامة</th>
            <th scope="col">SHA-256 مختصر</th>
            <th scope="col">حالة التحليل</th>
          </tr>
        </thead>
        <tbody>
          {evidence.map((item) => {
            const hash = item.preAnalysisHash?.sha256 ?? item.postAnalysisHash?.sha256;
            return (
              <tr key={item.id}>
                <td><bdi>{item.filename}</bdi></td>
                <td>{evidenceType(item)}</td>
                <td>{item.detectedType || 'لا يوجد توقيع مدعوم'}</td>
                <td>{extensionMatchLabel(item.extensionMatch)}</td>
                <td><bdi dir="ltr">{formatSize(item.size)}</bdi></td>
                <td>{integrityLabels[item.integrityStatus].title}</td>
                <td>{hash ? <code dir="ltr">{hash.slice(0, 12)}</code> : 'غير متاح'}</td>
                <td>{item.analysisStatus ?? item.error ?? 'غير متاح'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function HashAppendix({ evidence }: { evidence: Evidence[] }) {
  return (
    <section className="report-section" aria-labelledby="report-hashes-title">
      <h3 id="report-hashes-title">البصمات الكاملة ومقارنتها</h3>
      {evidence.length ? evidence.map((item) => {
        const duration = item.preAnalysisHash && item.postAnalysisHash
          ? new Date(item.postAnalysisHash.calculatedAt).getTime()
            - new Date(item.preAnalysisHash.calculatedAt).getTime()
          : null;
        return (
          <article className="report-appendix-item" key={item.id}>
            <h4><bdi>{item.filename}</bdi></h4>
            <dl className="report-hash-grid">
              <ReportHash label="SHA-256 قبل التحليل" snapshot={item.preAnalysisHash} />
              <ReportHash label="SHA-256 بعد التحليل" snapshot={item.postAnalysisHash} />
              {item.expectedHash && (
                <div>
                  <dt>البصمة المرجعية</dt>
                  <dd>
                    <code dir="ltr">{item.expectedHash}</code>
                    <span>نتيجة المقارنة: {referenceLabels[item.hashVerification ?? 'unverified']}</span>
                  </dd>
                </div>
              )}
            </dl>
            {duration !== null && Number.isFinite(duration) && (
              <p>مدة الفحص بين البصمتين: {formatNumber(duration)} ملّي ثانية</p>
            )}
          </article>
        );
      }) : <p>لا توجد أدلة لعرض بصماتها.</p>}
    </section>
  );
}

function ExifAppendix({ evidence }: { evidence: Evidence[] }) {
  const images = evidence.filter((item) => item.kind === 'image' && (item.metadataStatus || item.metadata));
  if (!images.length) return null;

  return (
    <section className="report-section" aria-labelledby="report-exif-title">
      <h3 id="report-exif-title">بيانات EXIF</h3>
      {images.map((item) => {
        const metadata = Object.entries(item.metadata ?? {});
        const hasGps = metadata.some(([key]) => key.toLowerCase().startsWith('gps'));
        return (
          <article className="report-appendix-item" key={item.id}>
            <h4><bdi>{item.filename}</bdi></h4>
            <p>{item.metadataStatus ?? 'لم يُشغّل استخراج EXIF بعد.'}</p>
            {metadata.length > 0 ? (
              <dl className="report-metadata-grid">
                {metadata.map(([key, value]) => (
                  <div key={key}>
                    <dt>{metadataLabel(key)}</dt>
                    <dd dir="auto">{String(value)}</dd>
                  </div>
                ))}
              </dl>
            ) : item.metadataStatus ? <p>لا توجد بيانات EXIF مسجلة.</p> : null}
            {hasGps && <p className="report-warning">قد تتضمن البيانات موقعًا دقيقًا؛ راجعها قبل مشاركة التقرير.</p>}
          </article>
        );
      })}
    </section>
  );
}

const analysisLabels: Record<CaseAnalysisKind, string> = {
  'image-metadata': 'استخراج بيانات الصورة',
  'apache-log': 'تحليل سجل Apache',
  'python-static': 'فحص Python الساكن',
  'code-security': 'فحص أمان الكود',
};

function AnalysisRunsSection({ runs }: { runs: CaseAnalysisRun[] }) {
  if (!runs.length) return null;
  return (
    <section className="report-section" aria-labelledby="report-analysis-title">
      <h3 id="report-analysis-title">التحليلات المكتملة</h3>
      <div className="report-analysis-list">
        {runs.map((run) => (
          <article key={run.id} className="report-analysis-item">
            <strong>{analysisLabels[run.kind]}</strong>
            <span><bdi dir="ltr">{run.evidenceId}</bdi></span>
            <time dateTime={run.startedAt}>{new Date(run.startedAt).toLocaleString('ar-SA-u-nu-latn')}</time>
            {run.summary && <p>{run.summary}</p>}
          </article>
        ))}
      </div>
    </section>
  );
}

function CodeSecuritySection({ caseResult }: { caseResult: CaseResult }) {
  const scans = caseResult.codeSecurityScans ?? [];
  if (!scans.length) return null;
  return (
    <section className="report-section" aria-labelledby="report-code-security-title">
      <h3 id="report-code-security-title">فحص أمان الكود</h3>
      {scans.map((scan) => (
        <article key={scan.evidenceId} className="report-code-scan">
          {scan.result
            ? <ComplianceReport result={scan.result} zipName={scan.filename} scannedAt={scan.scannedAt} />
            : <div className="report-analysis-item">
              <h4><bdi dir="ltr">{scan.filename}</bdi></h4>
              <p className={scan.status === 'failed' ? 'report-warning' : ''}>{scan.error || 'لم تُسجّل نتيجة لهذا الفحص.'}</p>
            </div>}
        </article>
      ))}
    </section>
  );
}

function CaseActionsSection({ actions }: { actions: CaseResult['actions'] }) {
  if (!actions?.length) return null;
  return (
    <section className="report-section" aria-labelledby="report-actions-title">
      <h3 id="report-actions-title">سجل الإجراءات داخل التطبيق</h3>
      <ol className="report-actions-list">
        {[...actions].sort((left, right) => left.timestamp.localeCompare(right.timestamp)).map((action) => (
          <li key={action.id}>
            <span>{action.description}</span>
            <time dateTime={action.timestamp}>{new Date(action.timestamp).toLocaleString('ar-SA-u-nu-latn')}</time>
          </li>
        ))}
      </ol>
      <p className="report-warning">هذا سجل للتفاعلات المسجلة داخل التطبيق، ولا يُعد سلسلة حيازة قانونية.</p>
    </section>
  );
}

export default function Report({ embedded = false, evidenceId, analysisEvidenceIds }: {
  embedded?: boolean;
  evidenceId?: string;
  analysisEvidenceIds?: string[];
}) {
  const { caseResult, setAnalystNotes, setCaseResult } = useCase();
  const [generatedAt] = useState(() => new Date().toISOString());
  if (!caseResult) return <Navigate to="/intake" replace />;
  const originalCase = caseResult;
  const result = evidenceId ? {
    ...originalCase,
    evidence: originalCase.evidence.filter((item) => item.id === evidenceId),
    findings: originalCase.findings.filter((finding) => finding.evidenceId === evidenceId),
    analysisRuns: (originalCase.analysisRuns ?? []).filter((run) => run.evidenceId === evidenceId),
    codeSecurityScans: (originalCase.codeSecurityScans ?? []).filter((scan) => scan.evidenceId === evidenceId),
    actions: (originalCase.actions ?? []).filter((action) => action.evidenceId === evidenceId),
  } : analysisEvidenceIds ? {
    ...originalCase,
    evidence: originalCase.evidence.filter((item) => analysisEvidenceIds.includes(item.id)),
    findings: originalCase.findings.filter((finding) => analysisEvidenceIds.includes(finding.evidenceId)),
    analysisRuns: (originalCase.analysisRuns ?? []).filter((run) => analysisEvidenceIds.includes(run.evidenceId)),
    codeSecurityScans: (originalCase.codeSecurityScans ?? []).filter((scan) => analysisEvidenceIds.includes(scan.evidenceId)),
    actions: (originalCase.actions ?? []).filter((action) => action.evidenceId && analysisEvidenceIds.includes(action.evidenceId)),
  } : caseResult;
  const isFileReport = Boolean(evidenceId || result.isSingleFile);
  const reportScope = evidenceId
    ? 'ملف محدد فقط'
    : result.isSingleFile
      ? 'تحليل ملف منفرد'
      : analysisEvidenceIds
        ? 'القضية — الأدلة التي شُغّل تحليلها'
        : 'القضية كاملة';

  const summary = buildReportSummary(result);
  const localFindingCount = result.findings.length;
  const codeFindingCount = (result.codeSecurityScans ?? []).reduce((count, scan) =>
    count + (scan.result?.linked_findings.length ?? 0) + (scan.result?.secrets_findings.length ?? 0), 0);
  const findingCount = localFindingCount;
  const completedAnalyses = (result.analysisRuns ?? []).filter((run) => run.status === 'completed');
  const attemptedAnalysis = (result.analysisRuns ?? []).length > 0;
  const hasCompletedAnalysis = completedAnalyses.length > 0
    || result.findings.length > 0
    || (result.codeSecurityScans ?? []).some((scan) => Boolean(scan.result));
  const hasLogAnalysis = completedAnalyses.some((run) => run.kind === 'apache-log');
  const hasSuccessfulLogin = result.findings.some((finding) => finding.ruleId === 'LOG-004');
  const successfulLoginSummary = hasSuccessfulLogin
    ? summary.successfulLoginLines.length
      ? `رُصد دخول ناجح بعد محاولات فاشلة (${summary.successfulLoginLines.length === 1 ? 'السطر' : 'الأسطر'}: ${summary.successfulLoginLines.map(formatNumber).join('، ')})`
      : 'رُصد دخول ناجح بعد محاولات فاشلة؛ رقم السطر غير متاح.'
    : 'لم يُرصد دخول ناجح بعد محاولات فاشلة.';
  const evidenceById = new Map(result.evidence.map((item) => [item.id, item]));
  const totalFindingsBySeverity = summary.severityCounts.high
    + summary.severityCounts.medium
    + summary.severityCounts.low;

  function printReport() {
    const timestamp = new Date().toISOString();
    setCaseResult({
      ...originalCase,
      actions: [...(originalCase.actions ?? []), {
        id: `action-print-${globalThis.crypto?.randomUUID?.() ?? timestamp}`,
        kind: 'report-print-requested',
        timestamp,
        description: 'طلب حفظ التقرير بصيغة PDF.',
      }],
    });
    window.setTimeout(() => window.print(), 0);
  }

  return (
    <div className={`page-shell report-page${embedded ? ' report-embedded' : ''}`}>
      <header className="page-heading report-toolbar no-print">
        <h1>معاينة تقرير {isFileReport ? 'الملف' : 'القضية'}</h1>
        <button type="button" className="button button-primary" onClick={printReport}>
          حفظ التقرير PDF <span aria-hidden="true">↗</span>
        </button>
      </header>
      {!isFileReport && <details className="disclosure report-notes no-print">
        <summary>ملاحظات المحلل <small>اختياري</small></summary>
        <div className="disclosure-body">
          <label className="field">
            <span>أضف ملاحظاتك للتقرير</span>
            <textarea
              value={result.analystNotes ?? ''}
              onChange={(event) => setAnalystNotes(event.target.value)}
              rows={3}
              maxLength={5000}
              dir="auto"
            />
          </label>
        </div>
      </details>}

      <article className="report-document" aria-labelledby="report-title">
        <header className="report-header">
          <div>
            <img className="report-logo" src={taqassiLogo} alt="تقصّي، TAQASSI" />
            <h2 id="report-title">{isFileReport ? 'تقرير تحليل ملف رقمي' : 'تقرير فحص الأدلة الرقمية'}</h2>
          </div>
          <dl className="report-header-meta">
            {!isFileReport && <>
              <div><dt>القضية</dt><dd><bdi>{result.caseName || result.caseReference}</bdi></dd></div>
              <div><dt>المرجع</dt><dd><bdi>{result.caseReference}</bdi></dd></div>
              <div><dt>المحلل</dt><dd><bdi>{result.analystName || 'غير محدد'}</bdi></dd></div>
            </>}
            <div><dt>نطاق التقرير</dt><dd>{reportScope}</dd></div>
            {isFileReport && result.evidence[0] && <div><dt>الملف</dt><dd><bdi>{result.evidence[0].filename}</bdi></dd></div>}
            <div>
              <dt>تاريخ الإنشاء</dt>
              <dd><time dateTime={generatedAt}>{new Date(generatedAt).toLocaleString('ar-SA-u-nu-latn')}</time></dd>
            </div>
          </dl>
        </header>
        {!isFileReport && result.caseDescription && <p className="report-description">{result.caseDescription}</p>}
        {result.isDemo && <p className="report-demo">بيانات تدريبية اصطناعية — ليست أدلة حقيقية.</p>}

        <section className="report-section" aria-labelledby="report-summary-title">
          <h3 id="report-summary-title">الخلاصة</h3>
          <ul className="report-summary-lines">
            <li>
              عدد المؤشرات المحلية حسب الخطورة: مرتفع {formatNumber(summary.severityCounts.high)} ·
              متوسط {formatNumber(summary.severityCounts.medium)} · منخفض {formatNumber(summary.severityCounts.low)}
              {' '}({formatNumber(totalFindingsBySeverity)} إجمالًا)
            </li>
            <li>عدد المصادر المشبوهة: {formatNumber(summary.suspiciousSources.length)}</li>
            {(result.codeSecurityScans ?? []).length > 0
              && <li>مؤشرات فحص أمان الكود: {formatNumber(codeFindingCount)}</li>}
            {hasLogAnalysis && <li>{successfulLoginSummary}</li>}
            <li>التحليلات المكتملة: {formatNumber(completedAnalyses.length)}</li>
            <li>سلامة الأدلة: {integritySummary(result.evidence)}</li>
            {!attemptedAnalysis && <li>لم يبدأ أي تحليل بعد؛ الأرقام والنتائج تعكس البيانات المتاحة فقط.</li>}
          </ul>
        </section>

        <AnalysisRunsSection runs={completedAnalyses} />

        {summary.suspiciousSources.length > 0 && (
          <section className="report-section" aria-labelledby="report-sources-title">
            <h3 id="report-sources-title">المصادر المشبوهة</h3>
            <div className="report-table-wrap">
              <table className="report-table report-sources-table">
                <thead>
                  <tr>
                    <th scope="col">عنوان IP</th>
                    <th scope="col">السلوك</th>
                    <th scope="col">أعلى خطورة</th>
                    <th scope="col">عدد المؤشرات</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.suspiciousSources.map((source) => (
                    <tr key={source.sourceIp}>
                      <td><code dir="ltr">{source.sourceIp}</code></td>
                      <td><ul className="report-behaviors">{source.behaviors.map((behavior) => <li key={behavior}>{behavior}</li>)}</ul></td>
                      <td><span className={`report-severity severity-${source.severity}`}>{severityLabels[source.severity]}</span></td>
                      <td>{formatNumber(source.findingCount)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {summary.sourceTimelines.length > 0 && <section className="report-section" aria-labelledby="report-timeline-title">
          <h3 id="report-timeline-title">الخط الزمني</h3>
          {summary.sourceTimelines.length > 0 ? (
            <div className="report-source-timelines">
              {summary.sourceTimelines.map((source) => (
                <article className="report-appendix-item" key={source.sourceIp}>
                  <h4><bdi dir="ltr">{source.sourceIp}</bdi></h4>
                  {source.events.length > 0 ? (
                    <ol className="report-timeline-events">
                      {source.events.map((event) => (
                        <li key={event.findingId}>
                          السطر {formatNumber(event.lineNumber)} — {event.title} ({severityLabels[event.severity]}).
                        </li>
                      ))}
                    </ol>
                  ) : <p>لا توجد أرقام أسطر مسجلة لهذا المصدر.</p>}
                </article>
              ))}
            </div>
          ) : <p>لا توجد أحداث مرتبطة بمصدر مشبوه.</p>}
        </section>}

        <CodeSecuritySection caseResult={result} />

        {hasCompletedAnalysis && <section className="report-section" aria-labelledby="report-findings-title">
          <h3 id="report-findings-title">المؤشرات</h3>
          {findingCount ? (
            <div className="report-table-wrap">
              <table className="report-table report-findings-table">
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">الخطورة</th>
                    <th scope="col">القاعدة</th>
                    <th scope="col">الوصف</th>
                    <th scope="col">الملف</th>
                    <th scope="col">الأسطر</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.orderedFindings.map((finding, index) => (
                    <tr key={finding.id}>
                      <td>{formatNumber(index + 1)}</td>
                      <td><span className={`report-severity severity-${finding.severity}`}>{severityLabels[finding.severity]}</span></td>
                      <td><bdi>{finding.ruleId}</bdi></td>
                      <td>
                        <strong>{finding.title}</strong>
                        <p>{finding.interpretation}</p>
                        <FindingEvidence finding={finding} />
                      </td>
                      <td><bdi>{evidenceById.get(finding.evidenceId)?.filename ?? 'غير محدد'}</bdi></td>
                      <td><bdi>{formatLines(finding.evidence.lineNumbers)}</bdi></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <p>لم تُسجّل مؤشرات ضمن الفحوصات المنفذة.</p>}
        </section>}

        {hasCompletedAnalysis && <section className="report-section" aria-labelledby="report-recommendations-title">
          <h3 id="report-recommendations-title">التوصيات</h3>
          {summary.recommendations.length ? (
            <ul className="report-recommendations">
              {summary.recommendations.map((item) => (
                <li key={`${item.ruleId}-${item.recommendation}`}>
                  <strong><bdi>{item.ruleId}</bdi> · {item.title} ({item.count === 1 ? 'مؤشر واحد' : `${formatNumber(item.count)} مؤشرات`}):</strong>
                  {' '}{item.recommendation}
                </li>
              ))}
            </ul>
          ) : <p>لا توجد توصيات مرتبطة بالمؤشرات.</p>}
        </section>}

        {!hasCompletedAnalysis && <section className="report-section report-empty-analysis" aria-labelledby="report-empty-analysis-title">
          <h3 id="report-empty-analysis-title">التحليل والنتائج</h3>
          <p>{attemptedAnalysis
            ? 'لم يكتمل أي تحليل بنجاح حتى الآن. راجع حالة الفحص في مساحة القضية قبل إصدار استنتاجات.'
            : 'لم يبدأ أي تحليل بعد. اختر دليلًا وشغّل الأداة المناسبة لتظهر النتائج الفعلية هنا.'}</p>
          <Link to="/case?section=analysis" className="button button-secondary">انتقل إلى التحليل</Link>
        </section>}

        <section className="report-section" aria-labelledby="report-evidence-title">
          <h3 id="report-evidence-title">الأدلة</h3>
          {result.evidence.length
            ? <EvidenceTable evidence={result.evidence} />
            : <p>لا توجد أدلة مرفقة بالقضية.</p>}
        </section>

        <section className="report-section" aria-labelledby="report-limitations-title">
          <h3 id="report-limitations-title">حدود التحليل</h3>
          {summary.limitations.general.length > 0 && (
            <ul className="report-limitations">
              {summary.limitations.general.map((limitation) => <li key={limitation}>{limitation}</li>)}
            </ul>
          )}
          {([
            ['log', 'حدود تحليل السجلات'],
            ['python', 'حدود تحليل Python'],
            ['image', 'حدود استخراج بيانات الصور'],
            ['code', 'حدود فحص أمان الكود'],
            ['other', 'حدود الملفات الأخرى'],
          ] as const).map(([kind, title]) => {
            const limitations = summary.limitations.byEvidenceType[kind];
            return limitations.length ? (
              <div className="report-limitation-group" key={kind}>
                <h4>{title}</h4>
                <ul className="report-limitations">
                  {limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}
                </ul>
              </div>
            ) : null;
          })}
          <p className="report-warning">
            لا يثبت التقرير وقوع اختراق أو هوية فاعل، ولا يمثل رأيًا قانونيًا أو شهادة امتثال.
          </p>
        </section>

        <section className="report-appendix" aria-labelledby="report-appendix-title">
          <h3 id="report-appendix-title">الملحق</h3>
          <HashAppendix evidence={result.evidence} />
          <ExifAppendix evidence={result.evidence} />
          <CaseActionsSection actions={result.actions} />
          {!isFileReport && <section className="report-section" aria-labelledby="report-notes-title">
            <h3 id="report-notes-title">ملاحظات المحلل</h3>
            <p className="notes-content" dir="auto">{result.analystNotes || 'لم تُضف ملاحظات.'}</p>
          </section>}
        </section>
      </article>
      {!evidenceId && <div className="page-actions no-print">
        <Link
          to={embedded ? '/case?section=overview' : '/results'}
          className="button button-secondary"
        >
          العودة للقضية
        </Link>
      </div>}
    </div>
  );
}
