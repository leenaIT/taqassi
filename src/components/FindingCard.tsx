// TODO (اليوم 2): Finding قابل للتوسيع — السبب، الأسطر، التوصية

import { useState } from 'react';
import type { Finding } from '../types/analysis';

export default function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false);

  return (
    <div>
      <button type="button" onClick={() => setOpen((o) => !o)}>
        {finding.title} — {finding.severity}
      </button>
      {open && (
        <div dir="ltr">
          <p>{finding.interpretation}</p>
          <p>{finding.recommendation}</p>
        </div>
      )}
    </div>
  );
}
