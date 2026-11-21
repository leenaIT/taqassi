import { useState, type MouseEvent } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useCase } from '../context/CaseContext';
import taqassiLogo from '../../attached_assets/Logo_Edit_With_Background_Removal_(2)_1795276104822.png';

function ExistingMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none">
        <path d="M5 17.5 17.5 5M8 5h9v9" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
        <circle cx="6.5" cy="18" r="1.5" fill="currentColor" />
      </svg>
    </span>
  );
}

export default function Navbar() {
  const { pathname } = useLocation();
  const { caseResult } = useCase();
  const [menuOpen, setMenuOpen] = useState(false);
  const isLanding = pathname === '/';

  function scrollToSection(id: string) {
    setMenuOpen(false);
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    document.getElementById(id)?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
  }

  function sectionLink(id: string) {
    return {
      href: `#${id}`,
      onClick: (event: MouseEvent<HTMLAnchorElement>) => {
        event.preventDefault();
        scrollToSection(id);
      },
    };
  }

  return (
    <nav className={`site-nav${isLanding ? ' landing-nav' : ''}`} dir="rtl" aria-label="التنقل الرئيسي">
      <Link to="/" className="brand-link" aria-label="تقصّي — الصفحة الرئيسية">
        {isLanding
          ? <img className="landing-nav-logo" src={taqassiLogo} alt="تقصّي، TAQASSI" />
          : <><ExistingMark /><span className="brand-name">تقصّي</span><span className="brand-latin" lang="en">TAQASSI</span></>}
      </Link>
      {isLanding ? <>
        <button type="button" className="mobile-toggle" aria-label={menuOpen ? 'إغلاق القائمة' : 'فتح القائمة'}
          aria-expanded={menuOpen} aria-controls="landing-navigation" onClick={() => setMenuOpen((open) => !open)}>
          <span /><span />
        </button>
        <div className="nav-links" id="landing-navigation" data-open={menuOpen}>
          <a className="landing-nav-link" {...sectionLink('home')}>الرئيسية</a>
          <a className="landing-nav-link" {...sectionLink('features')}>المميزات</a>
          <a className="landing-nav-link" {...sectionLink('how-it-works')}>كيف يعمل</a>
          <a className="landing-nav-link" {...sectionLink('privacy')}>الخصوصية</a>
          <Link to="/intake" className="nav-cta" onClick={() => setMenuOpen(false)}>ابدأ التحقيق</Link>
        </div>
      </> : <div className="nav-links">
        <Link to="/" className="nav-link">الرئيسية</Link>
        {caseResult && <Link to="/case?section=overview" className="nav-link">القضية الحالية</Link>}
        <Link to="/compliance" className="nav-link">أمان الكود</Link>
      </div>}
    </nav>
  );
}
