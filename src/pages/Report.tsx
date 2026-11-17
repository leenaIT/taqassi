// TODO (اليوم 3): معاينة التقرير بكل الأقسام

import { Navigate } from 'react-router-dom';
import { useCase } from '../context/CaseContext';
import { exportReport } from '../services/reporting/report';

export default function Report() {
  const { caseResult, setAnalystNotes } = useCase();
  if (!caseResult) return <Navigate to="/intake" replace />;

  return (
    <main className="p-6">
      <h1>تقرير تحليل الدليل</h1>
      <p dir="ltr">Case: {caseResult.caseReference}</p>
      <label>
        ملاحظات المحلل (اختياري)
        <textarea
          value={caseResult.analystNotes ?? ''}
          onChange={(e) => setAnalystNotes(e.target.value)}
        />
      </label>
      <button type="button" onClick={() => exportReport(caseResult)}>
        تنزيل التقرير PDF
      </button>
    </main>
  );
}
