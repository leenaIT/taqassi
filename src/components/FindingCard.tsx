import type { Finding } from '../types/analysis';
import { severityLabels } from '../utils/evidenceDisplay';
import FindingEvidence from './FindingEvidence';

export default function FindingCard({ finding }: { finding: Finding }) {
  return (
    <details className="disclosure finding-card">
      <summary>
        <span>{finding.title}</span>
        <span className={`severity severity-${finding.severity}`}>{severityLabels[finding.severity]}</span>
      </summary>
      <div className="disclosure-body finding-details">
        <p>{finding.interpretation}</p>
        <FindingEvidence evidence={finding.evidence} />
        <p><strong>التوصية:</strong> {finding.recommendation}</p>
        <small className="muted">القاعدة <bdi>{finding.ruleId}</bdi></small>
      </div>
    </details>
  );
}
