import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useCase } from '../context/CaseContext';
import { analyzeCase } from '../services/analyzeCase';
import { createDemoFiles } from '../services/demo';
import { showAnalysisStage } from '../utils/analysisProgress';
import type { AnalysisStage } from '../types/analysis';

export default function DemoButton({ onProgress }: { onProgress: (stage: AnalysisStage | null) => void }) {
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
        onStage: showAnalysisStage(onProgress),
      });
      setCaseResult(result);
      navigate('/results');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'تعذر تشغيل التجربة.');
    } finally {
      setBusy(false);
      onProgress(null);
    }
  }

  return (
    <span className="demo-control">
      <button type="button" className="button button-secondary" onClick={runDemo} disabled={busy}>
        {busy ? 'جارٍ الفحص…' : 'جرّب تقصّي'}
      </button>
      {error && <span role="alert" className="form-error">{error}</span>}
    </span>
  );
}
