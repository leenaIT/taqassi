import './CalmConcise.css';

function Mark() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M5 17.5 17.5 5M8 5h9v9" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="6.5" cy="18" r="1.5" fill="currentColor" />
    </svg>
  );
}

function Arrow() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path d="M4 10h11m-4-4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function LocalIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 3 19 6v5c0 4.7-3 8-7 10-4-2-7-5.3-7-10V6l7-3Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M8 12h8M12 8v8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export function CalmConcise() {
  return (
    <div className="taqassi-calm" dir="rtl">
      <header className="calm-header">
        <a className="calm-brand" href="#top" aria-label="تقصّي — الصفحة الرئيسية">
          <span className="calm-brand-mark"><Mark /></span>
          <span className="calm-brand-copy"><strong>تقصّي</strong><small>دفتر فحص الأدلة الرقمية</small></span>
        </a>
        <span className="calm-edition">مساحة فحص محلية</span>
      </header>

      <main id="top">
        <section className="calm-hero" aria-labelledby="calm-title">
          <div className="calm-hero-copy">
            <p className="calm-overline"><span /> توثيق هادئ. مراجعة أوضح.</p>
            <h1 id="calm-title">افهم ما في<br />ملفاتك <em>الرقمية.</em></h1>
            <p className="calm-intro">تقصّي يساعدك على فحص الملفات وتوثيق المؤشرات وسياقها.</p>
            <div className="calm-actions">
              <a className="calm-primary" href="#intake">ابدأ فحص دليل <Arrow /></a>
              <button className="calm-secondary" type="button">جرّب ببيانات تدريبية</button>
            </div>
            <p className="calm-privacy"><LocalIcon /> تحليل الملفات يتم محلياً في متصفحك.</p>
          </div>

          <div className="calm-art" aria-hidden="true">
            <div className="calm-art-halo" />
            <div className="calm-orbit orbit-one" />
            <div className="calm-orbit orbit-two" />
            <div className="calm-paper">
              <div className="paper-head"><span>تقصّي / ٠١</span><i /></div>
              <div className="paper-symbol"><Mark /></div>
              <div className="paper-line line-long" />
              <div className="paper-line line-mid" />
              <div className="paper-line line-short" />
              <div className="paper-foot"><span /><span /></div>
            </div>
            <span className="calm-art-caption">ملاحظة مرتبطة بمصدرها</span>
          </div>
        </section>

        <section className="calm-process" aria-labelledby="calm-process-title">
          <div className="process-title">
            <span className="calm-section-label">ببساطة</span>
            <h2 id="calm-process-title">من الملف إلى الملاحظة.</h2>
          </div>
          <ol className="process-list">
            <li><span>١</span><strong>أضف ملفاتك</strong></li>
            <li><span>٢</span><strong>راجع المؤشرات</strong></li>
            <li><span>٣</span><strong>وثّق ما ظهر</strong></li>
          </ol>
          <p className="calm-caveat">المؤشرات للمراجعة، وليست إثباتاً.</p>
        </section>
      </main>

      <footer className="calm-footer">
        <span className="footer-brand"><Mark /> تقصّي</span>
        <span>ملفاتك تبقى على جهازك.</span>
      </footer>
    </div>
  );
}
