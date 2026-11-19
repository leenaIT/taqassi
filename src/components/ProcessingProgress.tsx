import type { AnalysisStage } from '../types/analysis';

const stages: { key: AnalysisStage; label: string }[] = [
  { key: 'pre-hash', label: 'حساب البصمة الأولى' },
  { key: 'analysis', label: 'تحليل الأدلة' },
  { key: 'post-hash', label: 'حساب البصمة الثانية' },
  { key: 'verification', label: 'التحقق من السلامة' },
];

export default function ProcessingProgress({ stage }: { stage: AnalysisStage }) {
  const current = stages.findIndex(({ key }) => key === stage);
  return (
    <div className="processing-panel" aria-label="تقدّم الفحص">
      <p className="processing-status" role="status">المرحلة {current + 1} من 4: {stages[current].label}</p>
      <ol className="processing-steps">
        {stages.map(({ key, label }, index) => (
          <li key={key} aria-current={index === current ? 'step' : undefined} data-state={index < current ? 'done' : index === current ? 'current' : 'pending'}>
            <span aria-hidden="true">{index < current ? '✓' : index + 1}</span>{label}
          </li>
        ))}
      </ol>
    </div>
  );
}
