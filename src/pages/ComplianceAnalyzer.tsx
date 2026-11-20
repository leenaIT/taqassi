import { useEffect, useRef, useState } from 'react';
import ComplianceReport from '../components/compliance/ComplianceReport';
import { MAX_ZIP_BYTES } from '../services/compliance/archive';
import type { ComplianceResult, WorkerMessage } from '../services/compliance/types';

export default function ComplianceAnalyzer() {
  const [result, setResult] = useState<ComplianceResult | null>(null);
  const [error, setError] = useState('');
  const [progress, setProgress] = useState(0);
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const workerRef = useRef<Worker | null>(null);

  useEffect(() => () => workerRef.current?.terminate(), []);

  async function scan(file: File) {
    setError('');
    setResult(null);
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setError('اختر ملف ZIP فقط.');
      return;
    }
    if (file.size === 0) {
      setError('الملف فارغ.');
      return;
    }
    if (file.size > MAX_ZIP_BYTES) {
      setError('حجم الملف يتجاوز 50 ميغابايت.');
      return;
    }
    setBusy(true);
    setProgress(0);
    setStatus('قراءة الأرشيف');
    try {
      const data = await file.arrayBuffer();
      const worker = new Worker(new URL('../services/compliance/scan.worker.ts', import.meta.url), { type: 'module' });
      workerRef.current?.terminate();
      workerRef.current = worker;
      worker.onmessage = (event: MessageEvent<WorkerMessage>) => {
        const message = event.data;
        if (message.type === 'progress') {
          setProgress(message.percent);
          setStatus(message.message);
        } else if (message.type === 'complete') {
          setResult(message.result);
          setProgress(100);
          setStatus('اكتمل الفحص داخل المتصفح');
          setBusy(false);
          worker.terminate();
          workerRef.current = null;
        } else {
          setError(message.message);
          setBusy(false);
          worker.terminate();
          workerRef.current = null;
        }
      };
      worker.onerror = () => {
        setError('تعذر إكمال الفحص. تحقق من سلامة ZIP وحاول مجددًا.');
        setBusy(false);
        worker.terminate();
        workerRef.current = null;
      };
      worker.postMessage({ type: 'scan', data, projectName: file.name.replace(/\.zip$/i, '') }, [data]);
    } catch {
      setError('تعذر قراءة الملف داخل المتصفح.');
      setBusy(false);
    }
  }

  function clearResult() {
    workerRef.current?.terminate();
    workerRef.current = null;
    setResult(null);
    setError('');
    setStatus('');
    setProgress(0);
    setBusy(false);
  }

  function printReport() {
    const afterPrint = () => {
      window.removeEventListener('afterprint', afterPrint);
      clearResult();
    };
    window.addEventListener('afterprint', afterPrint);
    window.print();
  }

  return (
    <main className="page-shell compliance-page" dir="rtl">
      <header className="page-heading no-print">
        <span className="compliance-kicker">ECC-2:2024</span>
        <h1>فحص أمان الكود</h1>
        <p className="muted">ارفع مشروعًا مضغوطًا لمراجعة مؤشرات أمنية شائعة.</p>
      </header>

      {!result && (
        <section className="panel compliance-upload" aria-label="رفع مشروع">
          <label className="compliance-file-picker">
            <span>اختر ملف ZIP</span>
            <input id="project-zip" type="file" accept=".zip,application/zip" aria-label="اختر ملف ZIP" disabled={busy} onChange={(event) => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = '';
              if (file) void scan(file);
            }} />
          </label>
          <small>حتى 50 ميغابايت. تُفحص ملفات JavaScript وTypeScript وPython وPHP وJava وDart وملفات الإعداد المحددة.</small>
          <p className="privacy-badge">يُحلَّل كودك داخل متصفحك ولا يُرسل إلى أي خادم</p>
          {busy && (
            <div className="compliance-progress" aria-live="polite">
              <div className="progress-label"><span>{status}</span><bdi dir="ltr">{progress}%</bdi></div>
              <progress max="100" value={progress}>{progress}%</progress>
            </div>
          )}
          {error && <p className="form-error" role="alert">{error}</p>}
        </section>
      )}

      {result && (
        <>
          <div className="compliance-actions no-print">
            <button type="button" className="button button-primary" onClick={printReport}>طباعة / حفظ PDF</button>
            <button type="button" className="button button-secondary" onClick={clearResult}>إنهاء وحذف بيانات الفحص</button>
          </div>
          <ComplianceReport result={result} />
        </>
      )}
    </main>
  );
}
