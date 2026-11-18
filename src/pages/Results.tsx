import { Link, Navigate } from 'react-router-dom';
import EvidenceCard from '../components/EvidenceCard';
import FindingCard from '../components/FindingCard';
import { useCase } from '../context/CaseContext';

export default function Results() {
  const { caseResult } = useCase();
  if (!caseResult) return <Navigate to="/intake" replace />;

  return (
    <main className="page-shell">
      <div className="page-heading">
        <span className="eyebrow">الخطوة ٢ من ٣ · مراجعة النتائج</span>
        <h1>نتائج التوثيق والتحليل</h1>
        <p>القضية <bdi dir="auto">{caseResult.caseReference}</bdi>{caseResult.analystName && <> · المحلل {caseResult.analystName}</>}</p>
      </div>
      {caseResult.isDemo && (
        <div className="demo-notice" role="status">
          <strong>بيانات تدريبية اصطناعية</strong>
          <span>شُغّلت هذه الملفات عبر محركات التحليل نفسها؛ لا تمثل أدلة حقيقية.</span>
        </div>
      )}
      <div className="results-summary">
        <div><strong>{caseResult.evidence.length}</strong><span>أدلة موثقة</span></div>
        <div><strong>{caseResult.findings.length}</strong><span>مؤشرات للمراجعة</span></div>
        <p>النتائج آلية ومحدودة. راجع مواضع الدليل والسياق قبل اتخاذ أي إجراء.</p>
      </div>

      <section className="content-section">
        <div className="section-title">
          <span className="section-index">01</span>
          <div><h2>توثيق الأدلة</h2><p>البصمة والتوقيع والبيانات الوصفية التي أمكن استخراجها.</p></div>
        </div>
        {caseResult.evidence.length ? (
          <div className="evidence-grid">
            {caseResult.evidence.map((evidence) => <EvidenceCard key={evidence.id} evidence={evidence} />)}
          </div>
        ) : (
          <p className="empty-state">لا توجد أدلة في هذه القضية.</p>
        )}
      </section>

      <section className="content-section findings-section">
        <div className="section-title">
          <span className="section-index">02</span>
          <div><h2>المؤشرات</h2><p>كل مؤشر مرتبط بالدليل والمواضع التي استند إليها.</p></div>
        </div>
        {caseResult.findings.length === 0 ? (
          <div className="empty-state">
            <strong>لم تُعثر على مؤشرات مطابقة للقواعد المحدودة.</strong>
            <p>هذا لا يثبت خلو الملفات من المخاطر؛ بعض أنواع المحتوى لم تُحلل أو قد لا تغطيها القواعد.</p>
          </div>
        ) : (
          <div className="findings-list">
            {caseResult.findings.map((finding) => {
              const evidence = caseResult.evidence.find((item) => item.id === finding.evidenceId);
              return (
                <div className="finding-evidence-group" key={finding.id}>
                  {evidence && <p className="finding-source">الدليل: <bdi dir="auto">{evidence.filename}</bdi></p>}
                  <FindingCard finding={finding} />
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="limitations-panel">
        <h2>حدود الفحص</h2>
        <ul>{caseResult.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul>
      </section>
      <div className="page-actions">
        <Link to="/intake" className="button button-secondary">العودة للإدخال</Link>
        <Link to="/report" className="button button-primary">معاينة التقرير <span aria-hidden="true">←</span></Link>
      </div>
    </main>
  );
}
