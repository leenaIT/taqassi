import { useState } from 'react';
import { Link } from 'react-router-dom';
import DemoButton from '../components/DemoButton';
import ProcessingProgress from '../components/ProcessingProgress';
import type { AnalysisStage } from '../types/analysis';

export default function Landing() {
  const [stage, setStage] = useState<AnalysisStage | null>(null);

  return (
    <main className="landing page-shell">
      <section className="hero" aria-labelledby="hero-title">
        <div className="hero-emblem" aria-hidden="true">
          <svg width="36" height="36" viewBox="0 0 40 40" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round">
            <path d="M8 14V8h6m12 0h6v6M8 26v6h6m12 0h6v-6M24 24l4 4" />
            <circle cx="19" cy="19" r="7" />
          </svg>
        </div>
        <h1 id="hero-title">من الدليل إلى <span>المعلومة الأمنية</span></h1>
        <p className="hero-lede">وثّق أدلتك، حلّلها، وتحقق من سلامتها.</p>
        <div className="hero-actions">
          {stage ? <button type="button" className="button button-primary" disabled>ابدأ التحليل <span aria-hidden="true">←</span></button>
            : <Link to="/intake" className="button button-primary">ابدأ التحليل <span aria-hidden="true">←</span></Link>}
          <Link to="/compliance" className="button button-secondary">فحص أمان الكود</Link>
          <DemoButton onProgress={setStage} />
        </div>
        <p className="hero-privacy">
          <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
            <path d="M12 3 19 6v5c0 4.7-3 8-7 10-4-2-7-5.3-7-10V6l7-3Z" /><path d="m9 12 2 2 4-4" />
          </svg>
          تتم معالجة ملفاتك محليًا داخل المتصفح.
        </p>
      </section>
      {stage ? <ProcessingProgress stage={stage} /> : (
        <ol className="hero-workflow" aria-label="مسار العمل">
          {['توثيق', 'تحليل', 'تحقق', 'تقرير'].map((label, index) => (
            <li key={label}><span aria-hidden="true">0{index + 1}</span>{label}</li>
          ))}
        </ol>
      )}
    </main>
  );
}
