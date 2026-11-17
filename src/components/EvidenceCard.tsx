// TODO (اليوم 2): بطاقة لكل دليل — Hash + Copy, Magic Bytes, Metadata

import type { Evidence } from '../types/analysis';

export default function EvidenceCard({ evidence }: { evidence: Evidence }) {
  return (
    <div>
      <h3>{evidence.filename}</h3>
      <p>
        SHA-256: <code dir="ltr">{evidence.sha256}</code>
      </p>
    </div>
  );
}
