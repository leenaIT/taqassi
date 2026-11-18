import { Link } from 'react-router-dom';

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

function Arrow() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path d="M4 10h11m-4-4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function Navbar() {
  return (
    <nav className="site-nav" dir="rtl" aria-label="التنقل الرئيسي">
      <Link to="/" className="brand-link" aria-label="تقصّي — الصفحة الرئيسية">
        <Mark />
        <span>
          <span className="brand-name">تقصّي</span>
          <span className="brand-subtitle">دفتر فحص الأدلة الرقمية</span>
        </span>
      </Link>
      <div className="nav-links">
        <Link to="/intake" className="nav-link">طريقة العمل</Link>
        <Link to="/results" className="nav-link">المؤشرات</Link>
        <Link to="/report" className="nav-link">التقرير</Link>
        <Link to="/intake" className="nav-cta">ابدأ فحص دليل <Arrow /></Link>
      </div>
    </nav>
  );
}
