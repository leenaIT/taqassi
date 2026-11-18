import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import FileUploader from '../components/FileUploader';
import { useCase } from '../context/CaseContext';
import { analyzeCase } from '../services/analyzeCase';
import { MAX_FILE_SIZE } from '../constants/files';

export default function Intake() {
  const navigate = useNavigate();
  const { setCaseResult } = useCase();
  const [files, setFiles] = useState<File[]>([]);
  const [caseReference, setCaseReference] = useState('');
  const [analystName, setAnalystName] = useState('');
  const [expectedHash, setExpectedHash] = useState('');
  const [hashEvidence, setHashEvidence] = useState('ev-1');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    if (!files.length) {
      setError('أضف ملفًا واحدًا على الأقل للمتابعة.');
      return;
    }
    if (files.some((file) => file.size > MAX_FILE_SIZE)) {
      setError('أزل الملفات التي تتجاوز 50 MB ثم أعد المحاولة.');
      return;
    }
    if (expectedHash.trim() && !/^[a-fA-F0-9]{64}$/.test(expectedHash.trim())) {
      setError('أدخل بصمة SHA-256 صحيحة تتكون من 64 خانة سداسية عشرية.');
      return;
    }
    setBusy(true);
    try {
      const result = await analyzeCase({
        caseReference: caseReference.trim() || 'غير محدد',
        analystName: analystName.trim() || undefined,
        files,
        expectedHashes: expectedHash.trim()
          ? { [files[Number(hashEvidence.replace('ev-', '')) - 1] ? hashEvidence : 'ev-1']: expectedHash.trim() }
          : undefined,
      });
      setCaseResult(result);
      navigate('/results');
    } catch (cause) {
      setError(cause instanceof Error ? `تعذر بدء التحليل: ${cause.message}` : 'تعذر بدء التحليل. تحقق من صلاحية الملفات وحاول مجددًا.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="page-shell">
      <div className="page-heading">
        <span className="eyebrow">الخطوة ١ من ٣ · استلام الأدلة</span>
        <h1>أضف أدلتك الرقمية</h1>
        <p>أدخل معلومات القضية واختر الملفات. يُجرى التوثيق والفحص على جهازك فقط.</p>
      </div>
      <div className="privacy-notice">
        <strong>خصوصيتك محفوظة</strong>
        <span>لا حساب، لا رفع ملفات، ولا تخزين دائم. تُمسح البيانات عند إغلاق الصفحة أو تحديثها.</span>
      </div>
      <form className="intake-form" onSubmit={handleSubmit}>
        <section className="form-section">
          <div className="section-title">
            <span className="section-index">01</span>
            <div><h2>ملفات الأدلة</h2><p>الصيغ خارج نطاق التحليل ستُوثّق دون تحليل محتواها.</p></div>
          </div>
          <FileUploader files={files} onChange={setFiles} disabled={busy} />
        </section>
        <section className="form-section">
          <div className="section-title">
            <span className="section-index">02</span>
            <div><h2>بيانات القضية</h2><p>تُحفظ هذه البيانات في ذاكرة الصفحة الحالية فقط.</p></div>
          </div>
          <div className="form-grid">
            <label className="field">
              <span>رقم القضية <small>اختياري</small></span>
              <input value={caseReference} onChange={(event) => setCaseReference(event.target.value)} placeholder="مثال: IR-2026-014" maxLength={120} />
            </label>
            <label className="field">
              <span>اسم المحلل <small>اختياري</small></span>
              <input value={analystName} onChange={(event) => setAnalystName(event.target.value)} placeholder="الاسم" maxLength={120} />
            </label>
          </div>
        </section>
        <section className="form-section">
          <div className="section-title">
            <span className="section-index">03</span>
            <div><h2>التحقق من بصمة مرجعية</h2><p>اختياري — تتم المقارنة مع بصمة SHA-256 المحسوبة للملف المحدد.</p></div>
          </div>
          <div className="hash-reference-row">
            <label className="field">
              <span>البصمة المرجعية</span>
              <input className="hash-input" dir="ltr" value={expectedHash} onChange={(event) => setExpectedHash(event.target.value)} placeholder="64 خانة سداسية عشرية" maxLength={64} spellCheck={false} />
            </label>
            {files.length > 1 && (
              <label className="field">
                <span>الملف المستهدف</span>
                <select value={hashEvidence} onChange={(event) => setHashEvidence(event.target.value)}>
                  {files.map((file, index) => <option key={`${file.name}-${index}`} value={`ev-${index + 1}`}>{file.name}</option>)}
                </select>
              </label>
            )}
          </div>
        </section>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="form-submit">
          <p>سيستغرق الحساب وقتًا أطول مع الملفات الكبيرة. تبقى بياناتك في المتصفح.</p>
          <button type="submit" className="button button-primary" disabled={!files.length || busy}>
            {busy ? 'جارٍ حساب البصمات وفحص الملفات…' : 'بدء التوثيق والتحليل'}
            {!busy && <span aria-hidden="true">←</span>}
          </button>
        </div>
      </form>
    </main>
  );
}
