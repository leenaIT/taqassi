import type { CSSProperties } from 'react';
import type { ComplianceResult } from '../../services/compliance/types';

const severityLabels = { critical: 'حرج', high: 'عالٍ', medium: 'متوسط', low: 'منخفض' };
const statusLabels = { compliant: 'متوافق', partial: 'متوافق جزئيًا', noncompliant: 'غير متوافق', 'not-assessed': 'غير مقاس' };

export default function ComplianceReport({ result }: { result: ComplianceResult }) {
  const gaugeStyle = { '--score': `${result.overallScore ?? 0}%` } as CSSProperties & { '--score': string };
  return (
    <article className="compliance-report" dir="rtl" aria-labelledby="compliance-report-title">
      <header className="compliance-report-header">
        <div>
          <span className="compliance-report-brand">تقصّي <bdi dir="ltr">TAQASSI</bdi></span>
          <h2 id="compliance-report-title">تقرير فحص ECC-2:2024</h2>
          <p>{result.projectName}</p>
          <time dateTime={result.scannedAt}>{new Date(result.scannedAt).toLocaleString('ar-SA')}</time>
        </div>
        <div className="compliance-gauge" style={gaugeStyle} aria-label={`النتيجة ${result.overallScore ?? 'غير متاحة'} من 100`}>
          <strong>{result.overallScore === null ? '—' : `${result.overallScore}%`}</strong>
          <span>{result.overallLabel}</span>
        </div>
      </header>

      <section className="compliance-report-section" aria-labelledby="controls-heading">
        <h3 id="controls-heading">ملخص الضوابط</h3>
        <div className="compliance-control-grid">
          {result.controls.map((control) => (
            <article className="compliance-control-card" key={control.id}>
              <span className="control-number">{control.id}</span>
              <h4>{control.title}</h4>
              <strong>{control.score === null ? 'غير مقاس' : `${control.score}%`}</strong>
              <span className="control-status" data-status={control.status}>{statusLabels[control.status]}</span>
              <small>{control.passedRules} من {control.applicableRules} اجتازت الفحص</small>
            </article>
          ))}
        </div>
      </section>

      <section className="compliance-report-section" aria-labelledby="findings-heading">
        <h3 id="findings-heading">النتائج ({result.findings.length})</h3>
        {result.findings.length === 0 ? <p className="compliance-empty">لم يرصد الفحص أنماطًا مطابقة للقواعد المحددة.</p> : (
          <div className="compliance-table-wrap">
            <table className="compliance-findings-table">
              <thead><tr><th>القاعدة</th><th>الخطورة</th><th>الموقع</th><th>المقتطف</th><th>الملاحظة والإجراء</th></tr></thead>
              <tbody>
                {result.findings.map((finding) => (
                  <tr key={finding.id}>
                    <td><bdi dir="ltr">{finding.ruleId}</bdi></td>
                    <td><span className={`severity severity-${finding.severity}`}>{severityLabels[finding.severity]}</span></td>
                    <td><bdi dir="ltr">{finding.filePath}:{finding.lineNumber}</bdi></td>
                    <td><code dir="ltr">{finding.snippet}</code></td>
                    <td><p>{finding.description}</p><small>{finding.fixSuggestion}</small></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="compliance-report-section compliance-report-meta">
        <h3>نطاق الفحص</h3>
        <p>ملفات محللة: {result.scannedFileCount} · ملفات متجاوزة: {result.skippedFileCount}</p>
        <p>حزم من القائمة الثابتة: {result.dependencyReview.verified} · مشتبه بها: {result.dependencyReview.vulnerable} · غير مثبتة: {result.dependencyReview.unpinned} · إعدادات غير صالحة: {result.dependencyReview.malformedManifests}</p>
        <h4>حدود النتيجة</h4>
        <ul>{result.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
      </section>

      <footer className="compliance-disclaimer">
        هذا التقرير مؤشر لامتثال الكود المصدري فقط، ولا يُعد شهادة امتثال رسمية من الهيئة الوطنية للأمن السيبراني، ولا يشمل الضوابط الإدارية أو ضوابط البنية التحتية.
      </footer>
    </article>
  );
}
