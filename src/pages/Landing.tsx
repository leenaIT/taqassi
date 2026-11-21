import { useEffect, useRef, useState, type KeyboardEvent, type MouseEvent } from 'react';
import { Link } from 'react-router-dom';
import taqassiLogo from '../../attached_assets/Logo_Edit_With_Background_Removal_(2)_1795276104822.png';

const features = [
  ['إدارة القضايا', 'أنشئ قضية جديدة، وأضف بيانات المحقق والملفات المرتبطة بها، وتابع الأدلة والنتائج في مكان واحد.'],
  ['فحص الملفات', 'تعرّف على نوع الملف الحقيقي، واحسب بصمته الرقمية SHA-256 للمساعدة في التحقق من سلامته.'],
  ['تحليل الصور', 'استخرج البيانات الوصفية EXIF، مثل تاريخ الالتقاط ونوع الكاميرا والموقع الجغرافي إذا كانت متوفرة.'],
  ['تحليل السجلات', 'راجع السجلات الأمنية وحدد مؤشرات مثل محاولات تسجيل الدخول المتكررة والمسارات الحساسة والأخطاء غير المعتادة.'],
  ['تحليل أمان الأكواد', 'استعرض مؤشرات الثغرات البرمجية، ومواقعها وأسبابها والتوصيات المرتبطة بها، مع مراجعة المكتبات وربط بعض النتائج بضوابط NCA ذات العلاقة.'],
  ['توثيق الأدلة', 'نظّم معلومات الأدلة والإجراءات المرتبطة بها في سجل يساعد على تتبع ما حدث خلال التحقيق.'],
  ['تنظيم النتائج', 'استعرض الملاحظات الأمنية المرتبطة بكل دليل، مع توضيح موقع المشكلة وتفاصيلها.'],
  ['إعداد التقارير', 'اجمع معلومات القضية والأدلة والملاحظات الأمنية في تقرير PDF منظم.'],
];

const steps = [
  ['أنشئ قضية', 'أدخل معلومات القضية واسم المحقق.'],
  ['أضف الأدلة', 'أرفق الملفات أو الصور أو السجلات أو الأكواد التي تريد مراجعتها.'],
  ['استعرض النتائج', 'انتقل بين أدوات التحليل وراجع المعلومات والملاحظات المرتبطة بكل دليل.'],
  ['أصدر التقرير', 'راجع نتائج القضية وأنشئ تقريرًا يحتوي على الأدلة والملاحظات والتوصيات.'],
];

const previewLabels = ['فحص الأدلة', 'تحليل النتائج', 'تقرير التحقيق'];

const featureIcons = [
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M3.5 6.5h6l2 2h9v9.5a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5z" /><path d="M3.5 8.5h17" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 3.5h8l4 4v13H6z" /><path d="M14 3.5v4h4M9 12h6M9 15.5h6" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect x="3.5" y="4.5" width="17" height="15" rx="1.5" /><circle cx="9" cy="9.5" r="1.5" /><path d="m4.5 17 5-4 3.5 2.5 3-3 4.5 4" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 5.5h16v13H4zM8 9l-2 2 2 2m3 0 2-2-2-2m4 4h2" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="m12 3 7 3v5c0 4.3-3 7.4-7 10-4-2.6-7-5.7-7-10V6z" /><path d="m9 12 2 2 4-4" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 4.5h12v15H6zM9 8h6M9 11.5h6M9 15h3" /><circle cx="18" cy="17" r="3.5" /><path d="m16.7 17 1 1 1.7-2" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5" /><path d="M12 7v5l3 2" /></svg>,
  <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 3.5h8l4 4v13H6z" /><path d="M14 3.5v4h4M9 12h6M9 15.5h6" /><path d="M9 18h3" /></svg>,
];

function PreviewContent({ selected }: { selected: number }) {
  if (selected === 1) {
    return <>
      <div className="preview-frame-head"><span>مؤشرات الملف</span><span>training-access.log</span></div>
      <div className="preview-record">
        <strong>تكرار محاولات دخول فاشلة <span className="mini-tag">مرتفع</span></strong>
        <p>خمس استجابات 401/403 لمسار تسجيل الدخول من مصدر واحد خلال 32 ثانية. مؤشر للمراجعة، ولا يثبت نجاح الوصول.</p>
        <div className="preview-lines">
          <div>198.51.100.24 POST /login <span className="hit">401</span></div>
          <div>198.51.100.24 POST /login <span className="hit">401</span></div>
          <div>198.51.100.24 POST /login <span className="hit">403</span></div>
        </div>
      </div>
      <div className="preview-stamp"><span>LOG-001</span><span>5 استجابات</span><span>00:00:32</span></div>
    </>;
  }

  if (selected === 2) {
    return <>
      <div className="preview-frame-head"><span>تقرير فحص الأدلة الرقمية</span><span>TAQASSI / PDF</span></div>
      <div className="preview-record">
        <strong>ملخص القضية <span className="mini-tag">بيانات تدريبية</span></strong>
        <p>ملفان · مؤشرات للمراجعة · بيانات تدريبية اصطناعية — ليست أدلة حقيقية.</p>
        <div className="preview-stamp"><span>معلومات الأدلة</span><span>الملاحظات الأمنية</span><span>التوصيات</span></div>
      </div>
      <div className="preview-lines">sha256 · قبل التحليل &nbsp; / &nbsp; بعد التحليل<br />التقرير يجمع الأدلة والنتائج وحدود التحليل.</div>
    </>;
  }

  return <>
    <div className="preview-frame-head"><span>الأدلة المضافة</span><span>CASE / DEMO</span></div>
    <div className="preview-record">
      <strong><bdi dir="ltr">training-access.log</bdi></strong>
      <p>سجل نصي · SHA-256 قبل التحليل وبعده · بيانات تدريبية اصطناعية</p>
      <div className="preview-lines">
        <div><span className="hit">198.51.100.24</span> POST /login 401</div>
        <div><span className="hit">198.51.100.24</span> POST /login 403</div>
        <div>203.0.113.8 GET /.env 404</div>
      </div>
    </div>
    <div className="preview-stamp"><span>2 ملفات تدريبية</span><span><bdi dir="ltr">training-example.py</bdi></span><span>بصمة رقمية</span></div>
  </>;
}

export default function Landing() {
  const [selectedPreview, setSelectedPreview] = useState(0);
  const previewTabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    const elements = document.querySelectorAll<HTMLElement>('.landing-page [data-reveal]');
    if (!('IntersectionObserver' in window)) {
      elements.forEach((element) => element.classList.add('is-visible'));
      return;
    }
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    elements.forEach((element) => observer.observe(element));
    return () => observer.disconnect();
  }, []);

  function moveTab(event: KeyboardEvent<HTMLButtonElement>, current: number) {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight' && event.key !== 'Home' && event.key !== 'End') return;
    event.preventDefault();
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? previewLabels.length - 1
      : (current + (event.key === 'ArrowLeft' ? 1 : -1) + previewLabels.length) % previewLabels.length;
    setSelectedPreview(next);
    previewTabRefs.current[next]?.focus();
  }

  function scrollToSection(id: string) {
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    document.getElementById(id)?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
  }

  function footerSectionLink(id: string) {
    return {
      href: `#${id}`,
      onClick: (event: MouseEvent<HTMLAnchorElement>) => {
        event.preventDefault();
        scrollToSection(id);
      },
    };
  }

  return (
    <main className="landing-page" dir="rtl">
      <section className="hero-section" id="home" aria-labelledby="hero-title">
        <div className="land-wrap hero-grid">
          <div className="hero-text" data-reveal>
            <span className="land-kicker">منصة للتحقيق الرقمي</span>
            <h1 id="hero-title">توثيق الأدلة الرقمية وتحليلها الأولي</h1>
            <p>منصة تساعد على جمع الأدلة الرقمية وتنظيمها وتحليلها، من خلال فحص الملفات والصور والسجلات والأكواد البرمجية، وعرض النتائج والملاحظات الأمنية في تقرير واحد.</p>
            <div className="hero-actions">
              <Link to="/intake" className="land-button">ابدأ التحقيق <span className="arrow" aria-hidden="true">←</span></Link>
              <button type="button" className="land-button secondary" onClick={() => scrollToSection('features')}>تعرّف على المميزات</button>
            </div>
            <div className="hero-note">منهج واضح من إضافة الدليل إلى التقرير</div>
          </div>
          <div data-reveal>
            <div className="workspace-art" role="group" aria-label="معاينة توضيحية لواجهة تقصّي، بمحتوى تدريبي اصطناعي">
              <div className="workspace-window">
                <div className="window-top">
                  <span className="window-brand"><bdi className="mono">TAQASSI</bdi> · مساحة التحقيق</span>
                  <span className="window-tools" aria-hidden="true"><i /><i /><i /></span>
                </div>
                <div className="workspace-body">
                  <div className="workspace-content">
                    <div className="workspace-heading"><div><small>DEMO-001 · بيانات تدريبية اصطناعية</small><h3>إضافة الأدلة</h3></div></div>
                    <div className="mini-upload">
                      <span className="mini-upload-mark" aria-hidden="true">+</span>
                      <b>اسحب الملفات هنا أو اخترها</b>
                      <small>حتى 3 ملفات · حد أقصى 50 MB لكل ملف</small>
                    </div>
                    <ul className="mini-selected-files" aria-label="ملفات تدريبية توضيحية">
                      <li><bdi dir="ltr">training-access.log</bdi><span>سجل نصي</span></li>
                      <li><bdi dir="ltr">training-example.py</bdi><span>كود</span></li>
                    </ul>
                    <div className="mini-fields"><span>مرجع القضية <bdi>DEMO-001</bdi></span><span>اسم المحلل <bdi>بيانات تدريبية</bdi></span></div>
                    <div className="workspace-foot"><span>المعالجة الموضحة تختلف بحسب الأداة</span><span className="mini-submit">بدء الفحص</span></div>
                  </div>
                </div>
              </div>
            </div>
            <div className="hero-caption"><span>معاينة واجهة · بيانات تدريبية اصطناعية</span><span>01 / EVIDENCE REVIEW</span></div>
          </div>
        </div>
      </section>

      <section className="land-section features-section" id="features" aria-labelledby="features-title">
        <div className="land-wrap">
          <div className="section-intro" data-reveal>
            <div><span className="land-kicker">الأدوات في مكان واحد</span><h2 className="land-section-title" id="features-title">ماذا يمكنك أن تفعل في تقصّي؟</h2></div>
            <p className="land-copy">من تنظيم القضية إلى مراجعة المؤشرات، صُممت الأدوات لتعرض تفاصيل الدليل وسياقه بوضوح.</p>
          </div>
          <div className="features-layout">
            {features.map(([title, description], index) => (
              <article className="feature-item" key={title} data-reveal>
                <div className="feature-head"><span className="feature-icon">{featureIcons[index]}</span><span className="feature-no">0{index + 1}</span><h3>{title}</h3></div>
                <p>{description}</p>
                {index === 1 && <div className="feature-labels" aria-hidden="true"><span>SHA-256</span><span>قبل / بعد</span></div>}
                {index === 3 && <div className="feature-visual" aria-hidden="true"><i /><i /><i /><i /><i /></div>}
                {index === 6 && <div className="feature-line" aria-hidden="true" />}
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="land-section steps-section" id="how-it-works" aria-labelledby="steps-title">
        <div className="land-wrap">
          <div className="section-intro" data-reveal>
            <div><span className="land-kicker">مسار العمل</span><h2 className="land-section-title" id="steps-title">كيف تستخدم تقصّي؟</h2></div>
            <p className="land-copy">خطوات مترابطة تحفظ سياق القضية من أول ملف حتى التقرير.</p>
          </div>
          <ol className="steps-track">
            {steps.map(([title, description], index) => (
              <li className="step" key={title} data-reveal>
                <span className="step-marker" aria-hidden="true">0{index + 1}</span>
                <h3>{title}</h3><p>{description}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="land-section privacy-section" id="privacy" aria-labelledby="privacy-title">
        <div className="land-wrap privacy-grid">
          <div data-reveal>
            <span className="land-kicker">تعامل مدروس مع البيانات</span>
            <h2 className="land-section-title" id="privacy-title">خصوصية الملفات</h2>
            <p className="land-copy">نهتم بخصوصية الملفات أثناء التحليل. تُنفّذ بعض العمليات، مثل حساب البصمة الرقمية واستخراج بيانات الصور، داخل المتصفح، بينما تتطلب بعض أدوات الفحص معالجة على الخادم.</p>
          </div>
          <div className="privacy-aside" data-reveal>
            <strong>تختلف طريقة معالجة الملفات بحسب الأداة المستخدمة.</strong>
            <p>تعرّف على مسار الأداة قبل إضافة الأدلة، وراجع النتائج وحدود التحليل ضمن سياق القضية.</p>
            <div className="privacy-detail"><span aria-hidden="true" /> وضوح في المعالجة، دون ادعاء أن كل العمليات محلية</div>
          </div>
        </div>
      </section>

      <section className="land-section preview-section" id="platform-preview" aria-labelledby="preview-title">
        <div className="land-wrap">
          <div className="section-intro" data-reveal>
            <div><span className="land-kicker">داخل مساحة التحقيق</span><h2 className="land-section-title" id="preview-title">واجهة تضع الدليل أولًا</h2></div>
            <p className="land-copy">استكشف لمحة من الأدوات والنتائج والتقرير، بمثال تدريبي اصطناعي واضح.</p>
          </div>
          <div className="preview-tabs" role="tablist" aria-label="معاينات المنصة" dir="rtl">
            {previewLabels.map((label, index) => (
              <button key={label} ref={(element) => { previewTabRefs.current[index] = element; }} type="button" role="tab"
                id={`preview-tab-${index}`} aria-controls="preview-panel" aria-selected={selectedPreview === index}
                tabIndex={selectedPreview === index ? 0 : -1} className="preview-tab"
                onClick={() => setSelectedPreview(index)} onKeyDown={(event) => moveTab(event, index)}>{label}</button>
            ))}
          </div>
          <div className="preview-stage" role="tabpanel" id="preview-panel" aria-labelledby={`preview-tab-${selectedPreview}`} data-reveal>
            <div className="preview-description">
              <span className="mono">0{selectedPreview + 1} / 03</span>
              <h3>{previewLabels[selectedPreview]}</h3>
              <p>{selectedPreview === 0 ? 'عرض الملفات المضافة وبياناتها الأساسية، مع توثيق بصمات SHA-256.' : selectedPreview === 1 ? 'مؤشرات مستخرجة من السجل التدريبي للمراجعة، مع الأسطر المرتبطة بها.' : 'تجميع معلومات القضية والأدلة والملاحظات والتوصيات في تقرير قابل للحفظ PDF.'}</p>
            </div>
            <div className="preview-frame" aria-label="محتوى توضيحي اصطناعي">
              <PreviewContent selected={selectedPreview} />
            </div>
          </div>
          <p className="land-copy" style={{ fontSize: '11px', marginTop: '12px' }}>المحتوى المعروض للتوضيح فقط: بيانات تدريبية اصطناعية وليست أدلة حقيقية.</p>
        </div>
      </section>

      <section className="cta-section" aria-labelledby="cta-title">
        <div className="land-wrap" data-reveal>
          <span className="land-kicker">ابدأ من الدليل</span>
          <h2 className="land-section-title" id="cta-title">ابدأ باستخدام تقصّي</h2>
          <p>أنشئ قضية، وأضف الأدلة، واستعرض نتائج التحليل والتوثيق في مكان واحد.</p>
          <Link to="/intake" className="land-button">ابدأ التحقيق <span className="arrow" aria-hidden="true">←</span></Link>
        </div>
      </section>

      <footer className="land-footer">
        <div className="footer-grid">
          <div>
            <img className="footer-logo" src={taqassiLogo} alt="تقصّي، TAQASSI" />
            <p className="footer-description">منصة عربية لجمع الأدلة الرقمية وتنظيمها ومراجعة نتائجها الأولية.</p>
          </div>
          <nav className="footer-links" aria-label="روابط أقسام الصفحة">
            <a {...footerSectionLink('home')}>الرئيسية</a>
            <a {...footerSectionLink('features')}>المميزات</a>
            <a {...footerSectionLink('how-it-works')}>كيف يعمل</a>
            <a {...footerSectionLink('privacy')}>الخصوصية</a>
            <a {...footerSectionLink('platform-preview')}>معاينة المنصة</a>
          </nav>
        </div>
        <div className="footer-bottom"><span>© {new Date().getFullYear()} تقصّي</span><span>للمراجعة والتحليل الأولي، لا لإثبات وقوع اختراق.</span></div>
      </footer>
    </main>
  );
}
