import { useState } from 'react';
import ComplianceReport from '../components/compliance/ComplianceReport';
import { uploadZipForScan, type ScanApiResponse } from '../services/scanApi';

interface CompletedScan {
  result: ScanApiResponse;
  zipName: string;
  scannedAt: string;
}

export default function ComplianceAnalyzer() {
  const [completedScan, setCompletedScan] = useState<CompletedScan | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function scan(file: File) {
    setError('');
    setCompletedScan(null);
    setBusy(true);
    try {
      const result = await uploadZipForScan(file);
      setCompletedScan({ result, zipName: file.name, scannedAt: new Date().toISOString() });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'تعذر قراءة نتيجة الفحص من الخادم. حاول مجددًا.');
    } finally {
      setBusy(false);
    }
  }

  function clearResult() {
    setCompletedScan(null);
    setError('');
  }

  return (
    <main className="page-shell compliance-page" dir="rtl">
      {!completedScan && (
        <header className="page-heading no-print">
          <span className="compliance-kicker"><bdi dir="ltr">ECC-2:2024</bdi></span>
          <h1>فحص أمان الكود</h1>
          <p className="muted">
            يفحص ملفات <bdi dir="ltr">Python</bdi>، ويكشف <bdi dir="ltr">XSS</bdi> في <bdi dir="ltr">JavaScript</bdi>
          </p>
        </header>
      )}

      {!completedScan && (
        <section className="panel compliance-upload compliance-upload-controls no-print" aria-label="رفع مشروع">
          <p className="privacy-badge">سيُرسل الكود إلى خادم تقصّي للفحص، ويُحذف من الخادم بعد المعالجة.</p>
          <label className="compliance-file-picker" htmlFor="project-zip">
            <span>اختر ملف <bdi dir="ltr">ZIP</bdi></span>
            <input
              id="project-zip"
              type="file"
              accept=".zip,application/zip"
              aria-label="اختر ملف ZIP"
              disabled={busy}
              onChange={(event) => {
                const file = event.currentTarget.files?.[0];
                event.currentTarget.value = '';
                if (file) void scan(file);
              }}
            />
          </label>
          <small>الحد الأقصى 50 ميغابايت.</small>
          {busy && (
            <div className="compliance-progress" role="status" aria-live="polite">
              <span className="scan-loading-indicator" aria-hidden="true" />
              <p>جارٍ رفع الملف وفحصه على الخادم...</p>
            </div>
          )}
          {error && <p className="form-error" role="alert" dir="auto">{error}</p>}
        </section>
      )}

      {completedScan && (
        <>
          <div className="compliance-actions no-print">
            <button type="button" className="button button-primary" onClick={() => window.print()}>
              طباعة / PDF
            </button>
            <button type="button" className="button button-secondary" onClick={clearResult}>
              فحص ملف آخر
            </button>
          </div>
          <ComplianceReport
            result={completedScan.result}
            zipName={completedScan.zipName}
            scannedAt={completedScan.scannedAt}
          />
        </>
      )}
    </main>
  );
}
