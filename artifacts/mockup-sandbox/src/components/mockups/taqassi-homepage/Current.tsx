import './_group.css';

function Arrow() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path d="M4 10h11m-4-4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 3 19 6v5c0 4.7-3 8-7 10-4-2-7-5.3-7-10V6l7-3Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
      <path d="m9 12 2 2 4-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function NoteIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M7 3.75h7l4 4V20H7a2 2 0 0 1-2-2V5.75a2 2 0 0 1 2-2Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M14 4v4h4M8.5 12h7M8.5 15h7" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

function SearchIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="10.8" cy="10.8" r="6.3" stroke="currentColor" strokeWidth="1.5" />
      <path d="m15.4 15.4 4.1 4.1" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

function EvidenceArtwork() {
  return (
    <div className="evidence-art" aria-label="تصوير توضيحي لورقة فحص ومؤشر موثّق" role="img">
      <div className="art-grid" />
      <div className="art-orbit" />
      <span className="art-cross cross-a" />
      <span className="art-cross cross-b" />
      <div className="orbit-note note-a"><small>البيئة</small>محلية بالكامل</div>
      <div className="orbit-note note-b"><small>المخرجات</small>مؤشرات قابلة للتتبّع</div>
      <article className="document-card" aria-hidden="true" dir="rtl">
        <div className="doc-top">
          <span className="doc-stamp"><i /> مثال توضيحي فقط</span>
          <span className="doc-number">TQ / 01</span>
        </div>
        <h2 className="doc-title">بطاقة توثيق الدليل</h2>
        <div className="doc-meta">البصمة والبيانات الوصفية</div>
        <div className="doc-lines"><span className="doc-line" /><span className="doc-line" /><span className="doc-line" /></div>
        <div className="doc-finding">
          <span className="finding-dot" />
          <span className="finding-text"><b>تفاصيل مرتبطة بالمصدر</b>تظهر بعد تحليل ملفاتك فعليًا</span>
        </div>
      </article>
    </div>
  );
}

function Navbar() {
  return (
    <nav className="site-nav" dir="rtl" aria-label="التنقل الرئيسي">
      <a href="#/" className="brand-link" aria-label="تقصّي — الصفحة الرئيسية">
        <span className="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none">
            <path d="M5 17.5 17.5 5M8 5h9v9" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
            <circle cx="6.5" cy="18" r="1.5" fill="currentColor" />
          </svg>
        </span>
        <span><span className="brand-name">تقصّي</span><span className="brand-subtitle">دفتر فحص الأدلة الرقمية</span></span>
      </a>
      <div className="nav-links">
        <a href="#process-title" className="nav-link">طريقة العمل</a>
        <a href="#principles-title" className="nav-link">المؤشرات</a>
        <a href="#report" className="nav-link">التقرير</a>
        <a href="#intake" className="nav-cta">ابدأ فحص دليل <Arrow /></a>
      </div>
    </nav>
  );
}

export function Current() {
  return (
    <div className="taqassi-current" dir="rtl">
      <Navbar />
      <main className="landing">
        <section className="hero" aria-labelledby="hero-title">
          <div className="hero-copy">
            <span className="eyebrow">دفتر تقصّي رقمي · إصدار تجريبي</span>
            <h1 id="hero-title">كل دليل يحمل تفاصيل <em>تستحق التقصّي.</em></h1>
            <p className="hero-lede">افحص ملفاتك الرقمية، دوّن ما يظهر فيها، واحتفظ بسياق واضح لكل ملاحظة — من دون أن تغادر بياناتك جهازك.</p>
            <div className="hero-actions">
              <a href="#intake" className="button-primary">ابدأ بفحص دليل <Arrow /></a>
              <button type="button" className="demo-button">جرّب ببيانات تدريبية</button>
            </div>
            <div className="privacy-line"><ShieldIcon /> ملفاتك تبقى في المتصفح؛ لا رفع ولا إرسال إلى خادم.</div>
          </div>
          <EvidenceArtwork />
        </section>

        <section className="section-rule principles" aria-labelledby="principles-title">
          <div className="section-wrap">
            <div className="section-heading">
              <div><span className="section-kicker">مبادئ الفحص</span><h2 id="principles-title">أداة تساعدك على التتبّع، لا على القفز إلى الاستنتاج.</h2></div>
              <p>تقصّي يرتّب الملاحظات ويعرض حدودها بوضوح. القرار والتحقق يظلان بيد المحقّق.</p>
            </div>
            <div className="principle-grid">
              <article className="principle">
                <span className="principle-mark"><ShieldIcon /></span><span className="principle-index">١ — خصوصية أولاً</span>
                <h3>المعالجة على جهازك</h3><p>يتم الفحص داخل المتصفح. لا تُرفع الملفات ولا تُحفظ على خادم خارجي.</p>
              </article>
              <article className="principle">
                <span className="principle-mark"><SearchIcon /></span><span className="principle-index">٢ — أثر واضح</span>
                <h3>ملاحظات مرتبطة بمصدرها</h3><p>تُعرض المؤشرات مع الملف والسياق المتاح، لتسهيل المراجعة والعودة إلى الأصل.</p>
              </article>
              <article className="principle">
                <span className="principle-mark"><NoteIcon /></span><span className="principle-index">٣ — حدود معلنة</span>
                <h3>المؤشر ليس إثباتاً</h3><p>النتائج قرائن أولية للمراجعة فقط؛ لا تثبت وقوع حادثة ولا تستبدل التحليل المتخصص.</p>
              </article>
            </div>
          </div>
        </section>

        <section className="process-band" aria-labelledby="process-title">
          <div className="section-wrap process-layout">
            <div className="process-intro"><span className="section-kicker">سير عمل هادئ وواضح</span><h2 id="process-title">من الملف إلى ملاحظة قابلة للمراجعة.</h2><p>ثلاث خطوات تحفظ السياق وتترك مساحة كافية للحكم البشري.</p></div>
            <div className="steps">
              <article className="step"><span className="step-no">01 / أدخل</span><h3>أضف مواد القضية</h3><p>اختر الملفات وأدخل مرجع القضية ومعلوماتها اللازمة.</p></article>
              <article className="step"><span className="step-no">02 / راجع</span><h3>افحص المؤشرات</h3><p>اطّلع على التنبيهات وسياقها ومصدر كل ملاحظة.</p></article>
              <article className="step"><span className="step-no">03 / وثّق</span><h3>أنشئ تقريراً</h3><p>رتّب النتائج والقيود في تقرير واضح للطباعة والمراجعة.</p></article>
            </div>
          </div>
        </section>

        <section className="section-wrap closing" aria-label="ابدأ فحصاً جديداً">
          <div><span className="section-kicker">خطوة أولى، لا حكم نهائي</span><h2>ابدأ من الدليل. واترك الاستنتاج للأدلة.</h2><p>تقصّي مساحة عمل محلية لتوثيق الفحص الأولي بعناية.</p></div>
          <a href="#intake" className="button-primary">انتقل إلى إدخال الأدلة <Arrow /></a>
        </section>

        <footer className="section-wrap landing-footer">
          <span>تقصّي — دفتر فحص الأدلة الرقمية</span>
          <span className="footer-note"><ShieldIcon /> خصوصيتك جزء من طريقة العمل</span>
        </footer>
      </main>
    </div>
  );
}
