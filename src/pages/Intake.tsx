import { useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import DemoButton from '../components/DemoButton';
import FileUploader from '../components/FileUploader';
import { useCase } from '../context/CaseContext';
import { registerCase } from '../services/caseWorkspace';
import { MAX_FILE_SIZE } from '../constants/files';

export default function Intake() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const { caseResult, setCaseResult } = useCase();
  const isSingleFile = pathname === '/intake/file';
  const [files, setFiles] = useState<File[]>([]);
  const [caseName, setCaseName] = useState('');
  const [caseReference, setCaseReference] = useState('');
  const [caseDescription, setCaseDescription] = useState('');
  const [analystName, setAnalystName] = useState('');
  const [expectedHash, setExpectedHash] = useState('');
  const [hashFile, setHashFile] = useState<File>();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const hashFileIndex = files.indexOf(hashFile ?? files[0]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setError('');
    const reference = expectedHash.trim();
    if (!isSingleFile && !caseName.trim()) return setError('أدخل اسمًا للقضية.');
    if (!files.length) return setError('أضف ملفًا واحدًا على الأقل.');
    if (isSingleFile && files.length !== 1) return setError('اختر ملفًا واحدًا فقط.');
    if (files.some((file) => file.size > MAX_FILE_SIZE)) return setError('الحد 50 MB لكل ملف.');
    if (reference && !/^[a-fA-F0-9]{64}$/.test(reference)) return setError('أدخل بصمة SHA-256 من 64 خانة.');
    if (reference && hashFileIndex < 0) return setError('اختر الملف المرتبط بالبصمة.');

    if (caseResult && !window.confirm(
      'سيؤدي بدء مساحة جديدة إلى استبدال البيانات الحالية في هذه الجلسة. تابع فقط بعد حفظ ما تحتاجه من التقرير.',
    )) return;

    setBusy(true);
    try {
      const result = await registerCase({
        caseName: isSingleFile ? undefined : caseName.trim(),
        caseReference: isSingleFile ? '' : caseReference.trim() || caseName.trim(),
        caseDescription: caseDescription.trim() || undefined,
        analystName: analystName.trim() || undefined,
        files,
        expectedHashes: reference ? { [`ev-${hashFileIndex + 1}`]: reference } : undefined,
        isSingleFile,
      });
      setCaseResult(result);
      navigate('/case?section=overview');
    } catch {
      setError('تعذر إنشاء القضية وتوثيق الأدلة. حاول مجددًا.');
    } finally {
      setBusy(false);
    }
  }

  if (pathname === '/intake') {
    return (
      <main className="page-shell intake-page intake-choice-page" dir="rtl">
        <header className="page-heading">
          <p className="eyebrow">مساحة تقصّي</p>
          <h1>كيف تريد أن تبدأ؟</h1>
          <p>اختر مسار العمل المناسب. يمكنك تحليل ملف منفرد دون إنشاء قضية، أو جمع أدلة متعددة ضمن قضية.</p>
        </header>
        <div className="intake-path-grid">
          <Link to="/intake/file" className="intake-path-card">
            <span className="intake-path-number">01</span>
            <h2>تحليل ملف</h2>
            <p>ارفع ملفًا واحدًا، ثم ابدأ التحليل يدويًا واعرض نتيجته وتقريره.</p>
            <span className="intake-path-action">اختيار ملف للتحليل <span aria-hidden="true">←</span></span>
          </Link>
          <Link to="/intake/case" className="intake-path-card intake-path-case">
            <span className="intake-path-number">02</span>
            <h2>فتح قضية</h2>
            <p>سجّل بيانات القضية وأضف أدلة متعددة، ثم حلّل كل دليل عند الحاجة.</p>
            <span className="intake-path-action">إنشاء قضية <span aria-hidden="true">←</span></span>
          </Link>
        </div>
        <section className="demo-banner" aria-labelledby="demo-banner-title">
          <div>
            <h2 id="demo-banner-title">جرّب تقصّي بملفات جاهزة</h2>
            <p>ثلاثة ملفات تدريبية، بلا تحليل تلقائي. اختر التحليل يدويًا.</p>
          </div>
          <DemoButton label="جرّب الآن" className="button button-secondary" />
        </section>
      </main>
    );
  }

  return (
    <main className={`page-shell intake-page${isSingleFile ? ' single-file-intake' : ''}`} dir="rtl">
      <header className="page-heading">
        <div>
          <p className="eyebrow">{isSingleFile ? 'تحليل ملف منفرد' : 'مساحة تحقيق جديدة'}</p>
          <h1>{isSingleFile ? 'اختر ملفًا للتحليل' : 'ابدأ التحقيق'}</h1>
          <p>{isSingleFile
            ? 'ارفع ملفًا واحدًا فقط. لن يبدأ التحليل حتى تختار تشغيله يدويًا.'
            : 'سجّل القضية وأضف الأدلة أولًا. لن يبدأ أي تحليل حتى تختار الأداة المناسبة داخل مساحة القضية.'}</p>
        </div>
      </header>
      {!isSingleFile && <section className="demo-banner" aria-labelledby="demo-banner-title">
        <div>
          <h2 id="demo-banner-title">جرّب تقصّي بملفات جاهزة</h2>
          <p>حمّل بيانات قضية تجريبية، ثم جرّب تحليل الأدلة واستعراض النتائج بنفسك.</p>
        </div>
        <DemoButton label="جرّب الآن" className="button button-secondary" disabled={busy} />
      </section>}
      <form className="panel intake-form" onSubmit={handleSubmit}>
        {!isSingleFile && <div className="form-grid">
          <label className="field">
            <span>اسم القضية <small>مطلوب</small></span>
            <input value={caseName} onChange={(event) => setCaseName(event.target.value)} dir="auto" maxLength={120} disabled={busy} required />
          </label>
          <label className="field">
            <span>مرجع القضية <small>اختياري</small></span>
            <input value={caseReference} onChange={(event) => setCaseReference(event.target.value)} dir="auto" maxLength={120} disabled={busy} />
          </label>
          <label className="field">
            <span>اسم المحلل <small>اختياري</small></span>
            <input value={analystName} onChange={(event) => setAnalystName(event.target.value)} dir="auto" maxLength={120} disabled={busy} />
          </label>
        </div>}
        {!isSingleFile && <label className="field">
          <span>وصف القضية <small>اختياري</small></span>
          <textarea value={caseDescription} onChange={(event) => setCaseDescription(event.target.value)} dir="auto" rows={3} maxLength={1000} disabled={busy} />
        </label>}
        <FileUploader files={files} onChange={(next) => { setFiles(next); setError(''); }} disabled={busy} maxFiles={isSingleFile ? 1 : 3} />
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
        {busy && <p className="registration-status" role="status">{isSingleFile
          ? 'جارٍ توثيق الملف وحساب بصمته. لم يبدأ التحليل.'
          : 'جارٍ إنشاء القضية وتسجيل الأدلة وحساب بصماتها. لم يبدأ التحليل.'}</p>}
        <div className="form-submit">
          <button type="submit" className="button button-primary" disabled={!files.length || busy}>
            {busy ? isSingleFile ? 'جارٍ تجهيز الملف…' : 'جارٍ تجهيز القضية…' : isSingleFile ? 'تجهيز الملف' : 'إنشاء القضية'} <span aria-hidden="true">←</span>
          </button>
          {isSingleFile && <Link to="/intake" className="text-button">اختيار مسار آخر</Link>}
        </div>
      </form>
    </main>
  );
}
