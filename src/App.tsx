import { useLayoutEffect } from 'react';
import { HashRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import Navbar from './components/Navbar';
import { CaseProvider } from './context/CaseContext';
import Intake from './pages/Intake';
import ComplianceAnalyzer from './pages/ComplianceAnalyzer';
import Landing from './pages/Landing';
import Results from './pages/Results';

function ResetScroll() {
  const { pathname } = useLocation();
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
}

// HashRouter بدل BrowserRouter لأن GitHub Pages يطلّع 404 عند Refresh
export default function App() {
  return (
    <CaseProvider>
      <HashRouter>
        <ResetScroll />
        <Navbar />
        <Routes>
          <Route path="/" element={<Landing />} />
          <Route path="/intake" element={<Intake />} />
          <Route path="/intake/file" element={<Intake />} />
          <Route path="/intake/case" element={<Intake />} />
          <Route path="/case" element={<Results />} />
          <Route path="/results" element={<Results initialSection="findings" />} />
          <Route path="/report" element={<Results initialSection="report" />} />
          <Route path="/compliance" element={<ComplianceAnalyzer />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </HashRouter>
    </CaseProvider>
  );
}
