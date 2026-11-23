import { useState } from 'react';
import type { Evidence, HashSnapshot } from '../types/analysis';
import { evidenceType, formatSize, integrityLabels, referenceLabels } from '../utils/evidenceDisplay';
import ImageMetadataGrid from './ImageMetadataGrid';

function HashDetail({ label, snapshot, reference }: { label: string; snapshot?: HashSnapshot; reference?: string }) {
  const [copyStatus, setCopyStatus] = useState('');
  const hash = snapshot?.sha256 ?? reference;

  async function copyHash() {
    if (!hash) return;
    try {
      await navigator.clipboard.writeText(hash);
      setCopyStatus('تم النسخ');
    } catch {
      setCopyStatus('تعذر النسخ. حدد البصمة وانسخها يدويًا.');
    }
  }

  return (
    <div className="hash-block">
      <div className="hash-label-row">
        <strong>{label}</strong>
        {hash && <button type="button" className="text-button" onClick={copyHash} aria-label={`نسخ ${label}`}>نسخ</button>}
      </div>
      {hash ? <code dir="ltr" className="hash-value">{hash}</code> : <p className="muted">تعذر حساب البصمة</p>}
      {snapshot && <time dateTime={snapshot.calculatedAt}>{new Date(snapshot.calculatedAt).toLocaleString('ar')}</time>}
      {copyStatus && <p role="status" className="copy-status">{copyStatus}</p>}
    </div>
  );
}

export default function EvidenceCard({ evidence, findingCount, showAnalysisStatus = true }: {
  evidence: Evidence;
  findingCount: number;
  showAnalysisStatus?: boolean;
}) {
  const integrity = integrityLabels[evidence.integrityStatus];
  return (
    <article className="panel evidence-card">
      <header className="evidence-card-header">
        <div>
          <h2 className="evidence-filename"><bdi>{evidence.filename}</bdi></h2>
          <div className="evidence-meta"><bdi>{evidenceType(evidence)}</bdi><span aria-hidden="true">·</span><bdi dir="ltr">{formatSize(evidence.size)}</bdi></div>
        </div>
        <span className="count-chip">{findingCount} مؤشرات</span>
      </header>
      <div className="integrity-status" data-status={evidence.integrityStatus}>
        <span className="status-dot" aria-hidden="true" />
        <div><strong>{integrity.title}</strong><p>{integrity.description}</p></div>
      </div>
      {showAnalysisStatus && (evidence.error || evidence.analysisStatus) && <p className={evidence.error ? 'form-error' : 'muted'}>{evidence.error ?? evidence.analysisStatus}</p>}
      {evidence.extensionMatch === false && <p className="form-warning">امتداد الملف لا يطابق توقيعه.</p>}

      <details className="disclosure">
        <summary>عرض تفاصيل البصمات</summary>
        <div className="disclosure-body hash-list">
          <HashDetail label="بصمة SHA-256 قبل التحليل" snapshot={evidence.preAnalysisHash} />
          <HashDetail label="بصمة SHA-256 بعد التحليل" snapshot={evidence.postAnalysisHash} />
          {evidence.expectedHash && (
            <div className="reference-check">
              <HashDetail label="البصمة المرجعية" reference={evidence.expectedHash} />
              <p>المقارنة مع بصمة ما قبل التحليل: <strong>{referenceLabels[evidence.hashVerification ?? 'unverified']}</strong></p>
            </div>
          )}
        </div>
      </details>
      {evidence.metadataStatus && (
        <details className="disclosure">
          <summary>بيانات الصورة <bdi>EXIF</bdi></summary>
          <div className="disclosure-body">
            <p className="muted">{evidence.metadataStatus}</p>
            <ImageMetadataGrid metadata={evidence.metadata ?? {}} />
          </div>
        </details>
      )}
    </article>
  );
}
