import { useState } from 'react';
import { Navigate, Link } from 'react-router-dom';
import FindingEvidence from '../components/FindingEvidence';
import { useCase } from '../context/CaseContext';
import { evidenceType, formatSize, integrityLabels, referenceLabels, severityLabels } from '../utils/evidenceDisplay';
import { metadataLabel } from '../utils/metadataLabels';
import type { Evidence, HashSnapshot } from '../types/analysis';

function ReportHash({ label, snapshot }: { label: string; snapshot?: HashSnapshot }) {
  return (
    <div className="report-hash">
      <dt>{label}</dt>
      <dd>{snapshot ? <>
        <code dir="ltr">{snapshot.sha256}</code>
        <time dateTime={snapshot.calculatedAt}>{new Date(snapshot.calculatedAt).toLocaleString('ar')}</time>
      </> : 'تعذر حساب البصمة'}</dd>
    </div>
  );
}

function ReportEvidence({ evidence, index, findingCount }: { evidence: Evidence; index: number; findingCount: number }) {
  const integrity = integrityLabels[evidence.integrityStatus];
  const metadata = Object.entries(evidence.metadata ?? {});
  return (
    <section className="report-evidence">
      <h3>{index + 1}. <bdi>{evidence.filename}</bdi></h3>
      <dl className="detail-grid">
        <div><dt>النوع</dt><dd><bdi>{evidenceType(evidence)}</bdi></dd></div>
        <div><dt>الحجم</dt><dd><bdi dir="ltr">{formatSize(evidence.size)}</bdi></dd></div>
        <div><dt>الامتداد</dt><dd><bdi>{evidence.extension || 'غير محدد'}</bdi></dd></div>
        <div><dt>التوقيع</dt><dd><bdi>{evidence.detectedType ?? 'لا يوجد توقيع مدعوم'}</bdi></dd></div>
        <div><dt>مطابقة الامتداد</dt><dd>{evidence.extensionMatch === null ? 'غير حاسمة' : evidence.extensionMatch ? 'متوافق' : 'غير متوافق'}</dd></div>
        <div><dt>وقت الفحص</dt><dd><time dateTime={evidence.analyzedAt}>{new Date(evidence.analyzedAt).toLocaleString('ar')}</time></dd></div>
        <div><dt>المؤشرات</dt><dd>{findingCount}</dd></div>
      </dl>
      <div className="report-integrity">
        <p><strong>{integrity.title}</strong> — {integrity.description}</p>
        <dl>
          <ReportHash label="بصمة SHA-256 قبل التحليل" snapshot={evidence.preAnalysisHash} />
          <ReportHash label="بصمة SHA-256 بعد التحليل" snapshot={evidence.postAnalysisHash} />
          {evidence.expectedHash && (
            <div className="report-hash">
              <dt>البصمة المرجعية</dt>
              <dd><code dir="ltr">{evidence.expectedHash}</code></dd>
              <dd>المقارنة مع بصمة ما قبل التحليل: <strong>{referenceLabels[evidence.hashVerification ?? 'unverified']}</strong></dd>
            </div>
          )}
        </dl>
      </div>
      {evidence.metadataStatus && <p>{evidence.metadataStatus}</p>}
      {metadata.length > 0 && <>
        <dl className="detail-grid">
          {metadata.map(([key, value]) => <div key={key}><dt>{metadataLabel(key)}</dt><dd dir="auto">{String(value)}</dd></div>)}
        </dl>
        {metadata.some(([key]) => key.startsWith('gps')) && <p className="report-warning">قد تتضمن البيانات موقعًا دقيقًا. راجعها قبل مشاركة التقرير.</p>}
      </>}
      {evidence.analysisStatus && <p>{evidence.analysisStatus}</p>}
      {evidence.error && <p className="report-warning">{evidence.error}</p>}
    </section>
  );
}

export default function Report() {
  const { caseResult, setAnalystNotes } = useCase();
  const [generatedAt] = useState(() => new Date().toISOString());
  if (!caseResult) return <Navigate to="/intake" replace />;

  return (
    <main className="page-shell report-page">
      <header className="page-heading report-toolbar no-print">
        <h1>معاينة التقرير</h1>
        <button type="button" className="button button-primary" onClick={() => window.print()}>حفظ التقرير PDF <span aria-hidden="true">↗</span></button>
      </header>
      <details className="disclosure report-notes no-print">
        <summary>ملاحظات المحلل <small>اختياري</small></summary>
        <div className="disclosure-body">
          <label className="field">
            <span>أضف ملاحظاتك للتقرير</span>
            <textarea value={caseResult.analystNotes ?? ''} onChange={(event) => setAnalystNotes(event.target.value)} rows={3} maxLength={5000} dir="auto" />
          </label>
        </div>
      </details>
      <article className="report-document" aria-labelledby="report-title">
        <header className="report-header">
          <div><span className="report-brand">تقصّي <bdi lang="en">TAQASSI</bdi></span><h2 id="report-title">تقرير فحص الأدلة الرقمية</h2></div>
          <time dateTime={generatedAt}>{new Date(generatedAt).toLocaleString('ar')}</time>
        </header>
        {caseResult.isDemo && <p className="report-demo">بيانات تدريبية اصطناعية — ليست أدلة حقيقية.</p>}
        <section className="report-section">
          <h3>معلومات القضية</h3>
          <dl className="detail-grid">
            <div><dt>المرجع</dt><dd><bdi>{caseResult.caseReference}</bdi></dd></div>
            <div><dt>المحلل</dt><dd><bdi>{caseResult.analystName || 'غير محدد'}</bdi></dd></div>
          </dl>
        </section>
        <section className="report-section">
          <h3>ملخص الأدلة</h3>
          <p>{caseResult.evidence.length} ملفات · {caseResult.findings.length} مؤشرات أمنية</p>
        </section>
        <section className="report-section">
          <h3>توثيق الأدلة والتحقق من سلامتها</h3>
          {caseResult.evidence.map((evidence, index) => (
            <ReportEvidence key={evidence.id} evidence={evidence} index={index}
              findingCount={caseResult.findings.filter(({ evidenceId }) => evidenceId === evidence.id).length} />
          ))}
        </section>
        <section className="report-section">
          <h3>المؤشرات والأدلة الداعمة</h3>
          {caseResult.findings.length === 0 ? <p>لم تُسجّل مؤشرات ضمن الفحوصات المنفذة.</p> : (
            <ol className="report-findings">
              {caseResult.findings.map((finding) => {
                const evidence = caseResult.evidence.find((item) => item.id === finding.evidenceId);
                return (
                  <li key={finding.id}>
                    <h4>{finding.title} <small>· {severityLabels[finding.severity]}</small></h4>
                    <p><bdi>{evidence?.filename ?? 'غير محدد'}</bdi> · <bdi>{finding.ruleId}</bdi></p>
                    <p>{finding.interpretation}</p>
                    <FindingEvidence evidence={finding.evidence} />
                  </li>
                );
              })}
            </ol>
          )}
        </section>
        {caseResult.findings.length > 0 && (
          <section className="report-section">
            <h3>التوصيات</h3>
            <ol className="report-recommendations">
              {caseResult.findings.map((finding) => <li key={finding.id}>{finding.recommendation}</li>)}
            </ol>
          </section>
        )}
        {caseResult.analystNotes && (
          <section className="report-section">
            <h3>ملاحظات المحلل</h3><p className="notes-content" dir="auto">{caseResult.analystNotes}</p>
          </section>
        )}
        <section className="report-section">
          <h3>حدود التحليل</h3>
          <ul className="report-limitations">{caseResult.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul>
          <p className="report-warning">لا يثبت التقرير وقوع اختراق أو هوية فاعل، ولا يمثل رأيًا قانونيًا أو شهادة امتثال.</p>
        </section>
      </article>
      <div className="page-actions no-print">
        <Link to="/results" className="button button-secondary">العودة للنتائج</Link>
      </div>
    </main>
  );
}
