import { Link } from 'react-router-dom';

export default function Navbar() {
  return (
    <nav className="flex items-center justify-between px-6 py-4">
      <Link to="/" className="text-xl font-bold">
        تقصّي
      </Link>
      <Link to="/intake">ابدأ تحليل دليل</Link>
    </nav>
  );
}
