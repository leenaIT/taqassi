import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useCase } from '../context/CaseContext';
import { registerCase } from '../services/caseWorkspace';
import { createDemoFiles } from '../services/demo';

export default function DemoButton({
  label = 'جرّب الآن',
  className = 'button button-secondary',
  disabled: externallyDisabled = false,
  confirmReset = false,
}: {
  label?: string;
  className?: string;
  disabled?: boolean;
  confirmReset?: boolean;
}) {
  const navigate = useNavigate();
  const { caseResult, setCaseResult, savedCaseResults, setSavedCaseResults } = useCase();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function createDemoCase() {
    if (busy || externallyDisabled) return;
    if (confirmReset && caseResult?.isDemo && (caseResult.analysisRuns?.length ?? 0) > 0 && !window.confirm(
      'سيُعاد إعداد الديمو وتُحذف نتائجه الحالية من الجلسة. هل تريد المتابعة؟',
    )) return;

    setBusy(true);
    setError('');
    try {
      const result = await registerCase({
        caseReference: 'DEMO-001',
        caseName: 'قضية تدريبية',
        caseDescription: 'ملفات تدريبية اصطناعية: صورة ببيانات EXIF، وسجل Apache، ومشروع برمجي لفحصه يدويًا.',
        analystName: 'بيانات تدريبية',
        files: await createDemoFiles(),
        isDemo: true,
      });
      if (caseResult && !confirmReset) setSavedCaseResults([...savedCaseResults, caseResult]);
      setCaseResult(result);
      navigate('/case?section=overview');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'تعذر تجهيز ملفات التجربة.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <span className="demo-control">
      <button type="button" className={className} onClick={createDemoCase} disabled={busy || externallyDisabled}>
        {busy ? 'جارٍ تجهيز الأدلة…' : label}
      </button>
      {busy && <span className="demo-status" role="status">تُسجّل القضية وتُحسب بصمات الملفات؛ لن يبدأ أي تحليل تلقائيًا.</span>}
      {error && <span role="alert" className="form-error">{error}</span>}
    </span>
  );
}
