// TODO (اليوم 2): Finding قابل للتوسيع — السبب، الأسطر، التوصية

import { useState } from 'react';
import type { Finding } from '../types/analysis';

export default function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);

  return (
    <div>
      <button type="button" onClick={() => setOpen((o) => !o)}>
        <span>{finding.title}</span>
        <span className={`severity severity-${finding.severity}`}>{finding.severity === 'high' ? 'مرتفع' : finding.severity === 'medium' ? 'متوسط' : 'منخفض'}</span>
        <span className="finding-expand" aria-hidden="true">{open ? '−' : '+'}</span>
      </button>
      {open && (
        <div className="finding-details">
          <p>{finding.interpretation}</p>
          {finding.evidence.lineNumbers && (
            <p><strong>مواضع الدليل:</strong> <span dir="ltr">{finding.evidence.lineNumbers.map((line) => `#${line}`).join('، ')}</span></p>
          )}
          {finding.evidence.sourceIp && <p><strong>المصدر:</strong> <code dir="ltr">{finding.evidence.sourceIp}</code></p>}
          {finding.evidence.count !== undefined && <p><strong>عدد الاستجابات:</strong> {finding.evidence.count} {finding.evidence.timeframe && `خلال ${finding.evidence.timeframe}`}</p>}
          {finding.evidence.snippet && <pre dir="ltr">{finding.evidence.snippet}</pre>}
          <p className="finding-recommendation"><strong>للمراجعة:</strong> {finding.recommendation}</p>
          <small>قاعدة {finding.ruleId} · مؤشر يحتاج إلى تحقق بشري، وليس إثباتًا قاطعًا.</small>
        </div>
      )}
    </div>
  );
}
