import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import FileUploader from '../components/FileUploader';
import { useCase } from '../context/CaseContext';
import { analyzeCase } from '../services/analyzeCase';

export default function Intake() {
  const navigate = useNavigate();
  const { setCaseResult } = useCase();
  const [files, setFiles] = useState<File[]>([]);
  const [caseReference, setCaseReference] = useState('');
  const [analystName, setAnalystName] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!files.length) return;
    setBusy(true);
    try {
      const result = await analyzeCase({
        caseReference: caseReference.trim() || 'CASE-001',
        analystName: analystName.trim() || undefined,
        files,
      });
      setCaseResult(result);
      navigate('/results');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="p-6">
      <h1>إضافة دليل رقمي</h1>
      <form onSubmit={handleSubmit}>
        <FileUploader files={files} onChange={setFiles} />
        <label>
          الرقم المرجعي (اختياري)
          <input value={caseReference} onChange={(e) => setCaseReference(e.target.value)} />
        </label>
        <label>
          اسم المحلل (اختياري)
          <input value={analystName} onChange={(e) => setAnalystName(e.target.value)} />
        </label>
        {/* TODO: بصمة SHA-256 مرجعية (اختياري) */}
        <button type="submit" disabled={!files.length || busy}>
          {busy ? 'جارٍ التحليل…' : 'بدء التحليل'}
        </button>
      </form>
    </main>
  );
}
