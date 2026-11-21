import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import DemoButton from '../components/DemoButton';
import FileUploader from '../components/FileUploader';
import ProcessingProgress from '../components/ProcessingProgress';
import { useCase } from '../context/CaseContext';
import { analyzeCase } from '../services/analyzeCase';
import { MAX_FILE_SIZE } from '../constants/files';
import type { AnalysisStage } from '../types/analysis';
import { showAnalysisStage } from '../utils/analysisProgress';

export default function Intake() {
  const navigate = useNavigate();
  const { setCaseResult } = useCase();
  const [files, setFiles] = useState<File[]>([]);
  const [caseReference, setCaseReference] = useState('');
  const [analystName, setAnalystName] = useState('');
  const [expectedHash, setExpectedHash] = useState('');
  const [hashFile, setHashFile] = useState<File>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<AnalysisStage | null>(null);
  const hashFileIndex = files.indexOf(hashFile ?? files[0]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setError('');
    const reference = expectedHash.trim();
    if (!files.length) return setError('أضف ملفًا أولًا.');
    if (files.some((file) => file.size > MAX_FILE_SIZE)) return setError('الحد 50 MB لكل ملف.');
    if (reference && !/^[a-fA-F0-9]{64}$/.test(reference)) return setError('أدخل بصمة SHA-256 من 64 خانة.');
    if (reference && hashFileIndex < 0) return setError('اختر الملف المرتبط بالبصمة.');

    setBusy(true);
    try {
      const result = await analyzeCase({
        caseReference: caseReference.trim() || 'غير محدد',
        analystName: analystName.trim() || undefined,
        files,
        expectedHashes: reference ? { [`ev-${hashFileIndex + 1}`]: reference } : undefined,
        onStage: showAnalysisStage(setStage),
      });
      setCaseResult(result);
      navigate('/results');
    } catch {
      setError('تعذر إكمال الفحص. حاول مجددًا.');
    } finally {
      setBusy(false);
      setStage(null);
    }
  }

  return (
    <main className="page-shell intake-page">
      <header className="page-heading">
        <h1>إضافة الأدلة</h1>
        <DemoButton onProgress={setStage} label="أو جرّب بيانات تدريبية" disabled={busy} />
      </header>
      {stage ? <ProcessingProgress stage={stage} /> : (
        <form className="panel intake-form" onSubmit={handleSubmit}>
          <FileUploader files={files} onChange={(next) => { setFiles(next); setError(''); }} disabled={busy} />
          <div className="form-grid">
            <label className="field">
              <span>مرجع القضية <small>اختياري</small></span>
              <input value={caseReference} onChange={(event) => setCaseReference(event.target.value)} dir="auto" maxLength={120} disabled={busy} />
            </label>
            <label className="field">
              <span>اسم المحلل <small>اختياري</small></span>
              <input value={analystName} onChange={(event) => setAnalystName(event.target.value)} dir="auto" maxLength={120} disabled={busy} />
            </label>
          </div>
          <details className="disclosure">
            <summary>بصمة مرجعية <small>اختياري</small></summary>
            <div className="disclosure-body form-grid">
              <label className="field">
                <span>بصمة SHA-256</span>
                <input className="hash-input" dir="ltr" value={expectedHash}
                  onChange={(event) => { setExpectedHash(event.target.value); setHashFile((current) => current ?? files[0]); setError(''); }}
                  placeholder="64 خانة سداسية عشرية" maxLength={64} spellCheck={false} autoComplete="off" disabled={busy} />
              </label>
              {(files.length > 1 || (files.length > 0 && hashFileIndex < 0)) && (
                <label className="field">
                  <span>الملف المستهدف</span>
                  <select value={hashFileIndex} onChange={(event) => { setHashFile(files[Number(event.target.value)]); setError(''); }} disabled={busy}>
                    {hashFileIndex < 0 && <option value={-1} disabled>اختر ملفًا</option>}
                    {files.map((file, index) => <option key={index} value={index}>{file.name}</option>)}
                  </select>
                </label>
              )}
            </div>
          </details>
          {error && <p className="form-error" role="alert">{error}</p>}
          <div className="form-submit">
            <button type="submit" className="button button-primary" disabled={!files.length || busy}>
              بدء الفحص <span aria-hidden="true">←</span>
            </button>
          </div>
        </form>
      )}
    </main>
  );
}
