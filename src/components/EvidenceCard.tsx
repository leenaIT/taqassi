import { useState } from 'react';
import type { Evidence } from '../types/analysis';
import { metadataLabel } from '../utils/metadataLabels';

function formatSize(bytes: number) {
  return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(0)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default function EvidenceCard({ evidence }: { evidence: Evidence }) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const metadata = Object.entries(evidence.metadata ?? {});

  async function copyHash() {
    try {
      await navigator.clipboard.writeText(evidence.sha256);
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
      setCopyError(true);
    }
  }

  return (
    <article className="evidence-card">
      <header className="evidence-card-header">
        <span className={`evidence-kind kind-${evidence.kind}`}>{evidence.kind === 'image' ? 'صورة' : evidence.kind === 'log' ? 'سجل' : evidence.kind === 'python' ? 'Python' : 'ملف آخر'}</span>
        <span className="evidence-size">{formatSize(evidence.size)}</span>
      </header>
      <h3 className="evidence-filename" dir="auto">{evidence.filename}</h3>
      <dl className="evidence-details">
        <div><dt>النوع المكتشف</dt><dd>{evidence.detectedType ?? 'لم تُطابق توقيعًا مدعومًا'}</dd></div>
        <div>
          <dt>مطابقة الامتداد</dt>
          <dd>{evidence.extensionMatch === null ? 'غير حاسمة' : evidence.extensionMatch ? 'متوافق' : 'غير متوافق مع التوقيع'}</dd>
        </div>
        <div><dt>وقت الفحص</dt><dd dir="ltr">{new Date(evidence.analyzedAt).toLocaleString('ar')}</dd></div>
      </dl>
      <div className="hash-block">
        <div className="hash-label-row">
          <span>بصمة SHA-256</span>
          {evidence.hashVerification && (
            <span className={`hash-verification ${evidence.hashVerification}`}>
              {evidence.hashVerification === 'match' ? 'مطابقة' : 'غير مطابقة'}
            </span>
          )}
        </div>
        <code dir="ltr" className="hash-value">{evidence.sha256 || 'تعذر حساب البصمة'}</code>
        {evidence.sha256 && <button type="button" className="text-button" onClick={copyHash}>{copied ? 'تم النسخ' : 'نسخ البصمة'}</button>}
        {copyError && <p className="form-error">تعذر النسخ تلقائيًا؛ حدد البصمة وانسخها يدويًا.</p>}
      </div>
      {evidence.metadataStatus && <p className="metadata-status">{evidence.metadataStatus}</p>}
      {evidence.analysisStatus && <p className="analysis-status">{evidence.analysisStatus}</p>}
      {metadata.length > 0 && (
        <details className="metadata-details">
          <summary>بيانات الصورة الوصفية ({metadata.length})</summary>
          <dl className="metadata-list">
            {metadata.map(([key, value]) => (
              <div key={key}><dt>{metadataLabel(key)}</dt><dd dir="auto">{String(value)}</dd></div>
            ))}
          </dl>
          {metadata.some(([key]) => key.startsWith('gps')) && (
            <p className="metadata-warning">تتضمن البيانات إحداثيات موقع قد تكون دقيقة. راجعها قبل مشاركة التقرير.</p>
          )}
        </details>
      )}
      {evidence.error && <p className="analysis-error" role="status">{evidence.error}</p>}
    </article>
  );
}
