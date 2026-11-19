import { useState } from 'react';
import { ArrowLeft, ArrowUpRight, FilePlus2, FileText, ScanSearch, ShieldCheck } from 'lucide-react';
import './CalmConcise.css';

const steps = [
  { label: 'أضف الدليل', icon: FilePlus2 },
  { label: 'راجع المؤشرات', icon: ScanSearch },
  { label: 'احفظ التقرير', icon: FileText },
];

export function CalmConcise() {
  const [showPreviewNote, setShowPreviewNote] = useState(false);

  return (
    <div className="taqassi-calm" dir="rtl" lang="ar">
      <header className="calm-header">
        <span className="calm-brand">
          <span className="calm-mark"><ArrowUpRight aria-hidden="true" /></span>
          تقصّي
        </span>
      </header>

      <main className="calm-main">
        <section className="calm-hero" aria-labelledby="calm-title">
          <div className="calm-emblem" aria-hidden="true">
            <span className="calm-emblem-tile"><ScanSearch strokeWidth={1.4} /></span>
          </div>
          <h1 id="calm-title">فحص الأدلة الرقمية<span>.</span></h1>
          <p className="calm-intro">وثّق ملفاتك، راجع المؤشرات، واحفظ تقريرك.</p>
          <div className="calm-actions">
            <button className="calm-primary" type="button" onClick={() => setShowPreviewNote(true)}>
              ابدأ الفحص <ArrowLeft aria-hidden="true" />
            </button>
            <button className="calm-secondary" type="button" onClick={() => setShowPreviewNote(true)}>
              جرّب ببيانات تدريبية
            </button>
          </div>
          <p className="calm-privacy"><ShieldCheck aria-hidden="true" /> التحليل داخل متصفحك، دون رفع الملفات.</p>
          <div className="calm-preview-note" role="status">
            {showPreviewNote && 'للتجربة الفعلية، افتح معاينة التطبيق.'}
          </div>
        </section>

        <section className="calm-process" aria-label="خطوات الفحص">
          <ol className="calm-steps">
            {steps.map(({ label, icon: Icon }) => (
              <li key={label}><Icon aria-hidden="true" strokeWidth={1.6} /><span>{label}</span></li>
            ))}
          </ol>
          <p>المؤشرات للمراجعة، وليست إثباتًا.</p>
        </section>
      </main>
    </div>
  );
}
