import { Navigate, Link } from 'react-router-dom';
import { useCase } from '../context/CaseContext';
import { metadataLabel } from '../utils/metadataLabels';

function formatBytes(bytes: number) {
  return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(0)} KB` : `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function Report() {
  const { caseResult, setAnalystNotes } = useCase();
  if (!caseResult) return <Navigate to="/intake" replace />;

  const generatedAt = new Date().toLocaleString('ar');
  return (
    <main className="page-shell report-page">
      <div className="page-heading no-print">
        <span className="eyebrow">الخطوة ٣ من ٣ · التقرير</span>
        <h1>معاينة التقرير</h1>
        <p>اطبع التقرير أو اختر «حفظ بصيغة PDF» من نافذة الطباعة. يدعم المستند العربية واتجاه RTL.</p>
      </div>

      <article className="report-document" dir="rtl">
        <header className="report-header">
          <div>
            <span className="eyebrow">تقرير تقصّي رقمي محدود</span>
            <h1>تقرير توثيق وتحليل الأدلة</h1>
          </div>
          <p>تاريخ إعداد التقرير<br /><bdi>{generatedAt}</bdi></p>
        </header>
        {caseResult.isDemo && <p className="demo-notice"><strong>نسخة تدريبية</strong> — بيانات اصطناعية للتوضيح وليست أدلة حقيقية.</p>}

        <section className="report-section">
          <h2>معلومات القضية</h2>
          <dl className="report-info-grid">
            <div><dt>رقم القضية</dt><dd><bdi>{caseResult.caseReference}</bdi></dd></div>
            <div><dt>المحلل</dt><dd>{caseResult.analystName || 'غير محدد'}</dd></div>
            <div><dt>عدد الأدلة</dt><dd>{caseResult.evidence.length}</dd></div>
            <div><dt>المؤشرات</dt><dd>{caseResult.findings.length}</dd></div>
          </dl>
        </section>

        <section className="report-section">
          <h2>سجل الأدلة والبصمات</h2>
          {caseResult.evidence.map((evidence, index) => (
            <section className="report-evidence" key={evidence.id}>
              <h3>{index + 1}. <bdi dir="auto">{evidence.filename}</bdi></h3>
              <dl className="report-info-grid">
                <div><dt>الحجم</dt><dd>{formatBytes(evidence.size)}</dd></div>
                <div><dt>الامتداد</dt><dd dir="ltr">{evidence.extension || 'غير محدد'}</dd></div>
                <div><dt>النوع المكتشف</dt><dd>{evidence.detectedType ?? 'لا توجد مطابقة مع التوقيعات المدعومة'}</dd></div>
                <div><dt>مطابقة الامتداد</dt><dd>{evidence.extensionMatch === null ? 'غير حاسمة' : evidence.extensionMatch ? 'متوافق' : 'غير متوافق'}</dd></div>
                <div className="report-hash"><dt>SHA-256</dt><dd dir="ltr">{evidence.sha256 || 'تعذر حسابها'}</dd></div>
                {evidence.expectedHash && <>
                  <div className="report-hash"><dt>البصمة المرجعية</dt><dd dir="ltr">{evidence.expectedHash}</dd></div>
                  <div><dt>نتيجة المقارنة</dt><dd>{evidence.hashVerification === 'match' ? 'مطابقة' : 'غير مطابقة'}</dd></div>
                </>}
              </dl>
              {evidence.metadata && Object.keys(evidence.metadata).length > 0 && (
                <div className="report-metadata"><strong>بيانات وصفية مستخرجة</strong>
                  <dl>{Object.entries(evidence.metadata).map(([key, value]) => <div key={key}><dt>{metadataLabel(key)}</dt><dd>{String(value)}</dd></div>)}</dl>
                  {Object.keys(evidence.metadata).some((key) => key.startsWith('gps')) && (
                    <p className="report-warning">تتضمن البيانات إحداثيات موقع دقيقة؛ تحقّق من ملاءمة مشاركتها.</p>
                  )}
                </div>
              )}
              {evidence.metadataStatus && <p>{evidence.metadataStatus}</p>}
              {evidence.analysisStatus && <p>{evidence.analysisStatus}</p>}
              {evidence.error && <p className="report-warning">{evidence.error}</p>}
            </section>
          ))}
        </section>

        <section className="report-section">
          <h2>المؤشرات والتوصيات</h2>
          {!caseResult.findings.length ? <p>لم تُعثر على مؤشرات مطابقة للقواعد المحدودة. لا يعني ذلك خلو الأدلة من المخاطر.</p> : (
            <ol className="report-findings">
              {caseResult.findings.map((finding) => {
                const evidence = caseResult.evidence.find((item) => item.id === finding.evidenceId);
                return (
                  <li key={finding.id}>
                    <h3>{finding.title} <small>({finding.severity === 'high' ? 'مرتفع' : finding.severity === 'medium' ? 'متوسط' : 'منخفض'})</small></h3>
                    <p>{finding.interpretation}</p>
                    <p><strong>الدليل:</strong> {evidence?.filename ?? 'غير معروف'}{finding.evidence.lineNumbers?.length ? ` — الأسطر ${finding.evidence.lineNumbers.join('، ')}` : ''}</p>
                    {finding.evidence.snippet && <pre dir="ltr">{finding.evidence.snippet}</pre>}
                    <p><strong>التوصية:</strong> {finding.recommendation}</p>
                  </li>
                );
              })}
            </ol>
          )}
        </section>

        <section className="report-section no-print">
          <label className="field">
            <span>ملاحظات المحلل <small>اختياري — تضاف إلى نسخة الطباعة</small></span>
            <textarea value={caseResult.analystNotes ?? ''} onChange={(event) => setAnalystNotes(event.target.value)} rows={5} maxLength={5000} placeholder="دوّن ملاحظات المراجعة والسياق..." />
          </label>
        </section>
        {caseResult.analystNotes && (
          <section className="report-section print-notes">
            <h2>ملاحظات المحلل</h2>
            <p className="notes-content">{caseResult.analystNotes}</p>
          </section>
        )}

        <section className="report-section">
          <h2>حدود التحليل وإخلاء المسؤولية</h2>
          <ul className="report-limitations">{caseResult.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul>
          <p className="disclaimer">هذا التقرير يوثق نتائج أدوات فحص محدودة على الملفات المختارة فقط. المؤشرات لا تثبت وقوع اختراق أو هوية فاعل، ولا تمثل رأيًا قانونيًا أو شهادة امتثال.</p>
        </section>
        <footer className="report-footer">أُنشئ محليًا في المتصفح · لم تُرسل الملفات أو النتائج إلى خادم خارجي</footer>
      </article>

      <div className="page-actions no-print">
        <Link to="/results" className="button button-secondary">العودة للنتائج</Link>
        <button type="button" className="button button-primary" onClick={() => window.print()}>طباعة / حفظ PDF <span aria-hidden="true">↗</span></button>
      </div>
    </main>
  );
}
