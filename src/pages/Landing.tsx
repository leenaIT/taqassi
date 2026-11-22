import { useEffect, type MouseEvent } from 'react';
import { Link } from 'react-router-dom';
import DemoButton from '../components/DemoButton';
import taqassiLogo from '../../attached_assets/Logo_Edit_With_Background_Removal_(2)_1795276104822.png';

const features = [
  ['إدارة القضايا', 'أنشئ قضية جديدة، وأضف بيانات المحقق والملفات المرتبطة بها، وتابع الأدلة والنتائج في مكان واحد.'],
  ['فحص الملفات', 'تعرّف على نوع الملف الحقيقي، واحسب بصمته الرقمية SHA-256 للمساعدة في التحقق من سلامته.'],
  ['تحليل الصور', 'استخرج البيانات الوصفية EXIF، مثل تاريخ الالتقاط ونوع الكاميرا والموقع الجغرافي إذا كانت متوفرة.'],
  ['تحليل السجلات', 'حلّل سجلات Apache واكتشف تخمين كلمات المرور، والدخول الناجح بعده، وطلبات المسارات الحساسة، وأنماط الحقن، ومعدلات الأخطاء غير المعتادة.'],
  ['تحليل أمان الأكواد', 'شغّل فحص Semgrep وGitleaks يدويًا، وراجع مؤشرات الكود ومواقعها وأسبابها وربط النتائج المتاح بضوابط NCA.'],
  ['توثيق الأدلة', 'نظّم معلومات الأدلة والإجراءات المرتبطة بها في سجل يساعد على تتبع ما حدث خلال التحقيق.'],
  ['تنظيم النتائج', 'استعرض الملاحظات الأمنية المرتبطة بكل دليل، مع توضيح موقع المشكلة وتفاصيلها.'],
  ['إعداد التقارير', 'اجمع معلومات القضية والأدلة والملاحظات الأمنية في تقرير PDF منظم.'],
];

const steps = [
  ['أنشئ قضية', 'أدخل اسم القضية والمحلل ووصفًا مختصرًا عند الحاجة.'],
  ['أضف الأدلة', 'أرفق الملفات والصور والسجلات أو أرشيف المشروع البرمجي.'],
  ['شغّل التحليل', 'اختر أداة التحليل يدويًا لكل دليل وراجع نتائجها الفعلية.'],
  ['أصدر التقرير', 'اجمع معلومات القضية والأدلة والتحليلات المكتملة في تقرير واحد.'],
];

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

export default function Landing() {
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
            <p>منصة تساعد على تنظيم الأدلة الرقمية وتحليل الملفات والصور والسجلات والأكواد البرمجية، وعرض النتائج في تقرير واحد.</p>
            <div className="hero-actions">
              <Link to="/intake" className="land-button">ابدأ التحقيق <span className="arrow" aria-hidden="true">←</span></Link>
              <DemoButton label="جرّب الآن" className="land-button secondary" />
            </div>
            <p className="hero-demo-note">تجربة بملفات تدريبية؛ تُضاف الأدلة دون تشغيل أي تحليل تلقائيًا.</p>
          </div>
          <aside className="hero-flow" data-reveal aria-label="مسار العمل من الدليل إلى التقرير">
            <h2 className="hero-flow-heading"><span>من الدليل إلى التقرير</span><bdi dir="ltr">EVIDENCE / REVIEW / REPORT</bdi></h2>
            <ol className="hero-flow-list">
              <li><span className="hero-flow-index">01</span><span className="hero-flow-symbol" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M5 4.5h9l5 5v10H5zM14 4.5v5h5M8 14h8M8 17h5" /></svg></span><strong>أدلة منظّمة</strong><small>ملفات، صور، وسجلات</small></li>
              <li><span className="hero-flow-index">02</span><span className="hero-flow-symbol" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 3 19 6v5c0 4.2-3 7.3-7 10-4-2.7-7-5.8-7-10V6zM9 12h6M12 9v6" /></svg></span><strong>مراجعة يدوية</strong><small>اختر التحليل لكل دليل</small></li>
              <li><span className="hero-flow-index">03</span><span className="hero-flow-symbol" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M6 3.5h8l4 4v13H6zM14 3.5v4h4M9 12h6M9 15.5h6M9 18h3" /></svg></span><strong>تقرير القضية</strong><small>اجمع ما اكتمل من النتائج</small></li>
            </ol>
            <div className="hero-flow-foot"><span className="flow-rule" aria-hidden="true" />التحليل يبدأ باختيارك</div>
          </aside>
        </div>
      </section>

      <section className="land-section features-section" id="features" aria-labelledby="features-title">
        <div className="land-wrap">
          <div className="section-intro" data-reveal>
            <div><span className="land-kicker">الأدوات في مكان واحد</span><h2 className="land-section-title" id="features-title">ماذا يمكنك أن تفعل في تقصّي؟</h2></div>
          </div>
          <div className="features-layout">
            {features.map(([title, description], index) => (
              <article className="feature-item" key={title} data-reveal>
                <div className="feature-head"><span className="feature-icon">{featureIcons[index]}</span><span className="feature-no">0{index + 1}</span><h3>{title}</h3></div>
                <p>{description}</p>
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
          </nav>
        </div>
        <div className="footer-bottom"><span>© {new Date().getFullYear()} تقصّي</span><span>للمراجعة والتحليل الأولي، لا لإثبات وقوع اختراق.</span></div>
      </footer>
    </main>
  );
}
