import { useState } from 'react';
import { Link, Navigate } from 'react-router-dom';
import EvidenceCard from '../components/EvidenceCard';
import FindingCard from '../components/FindingCard';
import { useCase } from '../context/CaseContext';

export default function Results() {
  const { caseResult } = useCase();
  const [selectedId, setSelectedId] = useState<string>();
  if (!caseResult) return <Navigate to="/intake" replace />;
  const selected = caseResult.evidence.find(({ id }) => id === selectedId) ?? caseResult.evidence[0];
  const findings = caseResult.findings.filter(({ evidenceId }) => evidenceId === selected?.id);

  return (
    <main className="page-shell results-page">
      <header className="page-heading">
        <h1>نتائج الفحص</h1>
        <div className="results-summary">
          <span><strong>{caseResult.evidence.length}</strong> ملفات</span>
          <span><strong>{caseResult.findings.length}</strong> مؤشرات أمنية</span>
          {caseResult.isDemo && <span className="demo-badge">بيانات تدريبية اصطناعية</span>}
        </div>
      </header>

      {caseResult.evidence.length > 1 && (
        <div className="evidence-selector" role="group" aria-label="اختر ملف الدليل">
          {caseResult.evidence.map(({ id, filename }) => (
            <button key={id} type="button" aria-pressed={id === selected?.id} onClick={() => setSelectedId(id)}>
              <bdi>{filename}</bdi>
            </button>
          ))}
        </div>
      )}
      {selected && <EvidenceCard key={selected.id} evidence={selected} findingCount={findings.length} />}
      {findings.length > 0 && (
        <section className="findings-section" aria-labelledby="findings-heading">
          <h2 id="findings-heading">مؤشرات الملف</h2>
          <div className="findings-list">{findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}</div>
        </section>
      )}
      {caseResult.findings.length > 0 && <p className="results-caveat">المؤشرات للمراجعة، ولا تثبت وقوع اختراق.</p>}
      <div className="page-actions">
        <Link to="/intake" className="button button-secondary">العودة للإدخال</Link>
        <Link to="/report" className="button button-primary">متابعة إلى التقرير <span aria-hidden="true">←</span></Link>
      </div>
    </main>
  );
}
