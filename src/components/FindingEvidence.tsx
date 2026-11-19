import type { Finding } from '../types/analysis';

export default function FindingEvidence({ evidence }: { evidence: Finding['evidence'] }) {
  return (
    <>
      {!!evidence.lineNumbers?.length && <p><strong>الأسطر:</strong> <bdi>{evidence.lineNumbers.join('، ')}</bdi></p>}
      {evidence.sourceIp && <p><strong>المصدر:</strong> <code dir="ltr">{evidence.sourceIp}</code></p>}
      {evidence.count !== undefined && <p><strong>العدد:</strong> {evidence.count}{evidence.timeframe && ` · الفترة: ${evidence.timeframe}`}</p>}
      {evidence.snippet && <pre dir="ltr">{evidence.snippet}</pre>}
    </>
  );
}
