import { Link, Navigate } from 'react-router-dom';
import EvidenceCard from '../components/EvidenceCard';
import FindingCard from '../components/FindingCard';
import { useCase } from '../context/CaseContext';

export default function Results() {
  const { caseResult } = useCase();
  if (!caseResult) return <Navigate to="/intake" replace />;

  return (
    <main className="p-6">
      <h1>نتائج تحليل القضية</h1>
      <p dir="ltr">{caseResult.caseReference}</p>

      <section>
        <h2>توثيق الأدلة — Evidence Documentation</h2>
        {caseResult.evidence.map((ev) => (
          <EvidenceCard key={ev.id} evidence={ev} />
        ))}
      </section>

      <section>
        <h2>Security Findings</h2>
        {caseResult.findings.length === 0 ? (
          <p>لم يتم العثور على مؤشرات ضمن الفحوصات المتاحة.</p>
        ) : (
          caseResult.findings.map((f) => <FindingCard key={f.id} finding={f} />)
        )}
      </section>

      <Link to="/report">متابعة إلى التقرير</Link>
    </main>
  );
}
