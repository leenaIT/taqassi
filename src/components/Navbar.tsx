import { Link, useLocation } from 'react-router-dom';

function Mark() {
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
  return (
    <nav className="site-nav" dir="rtl" aria-label="التنقل الرئيسي">
      <Link to="/" className="brand-link" aria-label="تقصّي — الصفحة الرئيسية">
        <Mark />
        <span className="brand-name">تقصّي</span><span className="brand-latin" lang="en">TAQASSI</span>
      </Link>
      <div className="nav-links">
        {pathname !== '/' && <Link to="/" className="nav-link">الرئيسية</Link>}
        <Link to="/compliance" className="nav-link">محلّل ECC</Link>
      </div>
    </nav>
  );
}
