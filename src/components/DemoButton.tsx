import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useCase } from '../context/CaseContext';
import { analyzeCase } from '../services/analyzeCase';
import { createDemoFiles } from '../services/demo';

export default function DemoButton() {
  const navigate = useNavigate();
  const { setCaseResult } = useCase();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function runDemo() {
    setBusy(true);
    setError('');
    try {
      const result = await analyzeCase({
        caseReference: 'DEMO-001',
        analystName: 'بيانات تدريبية',
        files: createDemoFiles(),
        isDemo: true,
      });
      setCaseResult(result);
      navigate('/results');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'تعذر تشغيل التجربة.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <span className="demo-control">
      <button type="button" className="demo-button" onClick={runDemo} disabled={busy}>
        {busy ? 'جارٍ تشغيل التحليل…' : 'جرّب ببيانات تدريبية'}
      </button>
      {error && <span role="alert" className="form-error">{error}</span>}
    </span>
  );
}
