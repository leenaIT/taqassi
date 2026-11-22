// بيانات القضية بالذاكرة فقط — بدون localStorage (Privacy by Design)

import { createContext, useContext, useState, type ReactNode } from 'react';
import type { CaseResult } from '../types/analysis';

interface CaseContextValue {
  caseResult: CaseResult | null;
  setCaseResult: (result: CaseResult | null) => void;
  savedCaseResults: CaseResult[];
  setSavedCaseResults: (results: CaseResult[]) => void;
  setAnalystNotes: (notes: string) => void;
}

const CaseContext = createContext<CaseContextValue | null>(null);

export function CaseProvider({ children }: { children: ReactNode }) {
  const [caseResult, setCaseResult] = useState<CaseResult | null>(null);
  const [savedCaseResults, setSavedCaseResults] = useState<CaseResult[]>([]);

  const setAnalystNotes = (notes: string) =>
    setCaseResult((prev) => (prev ? { ...prev, analystNotes: notes } : prev));

  return (
    <CaseContext.Provider value={{ caseResult, setCaseResult, savedCaseResults, setSavedCaseResults, setAnalystNotes }}>
      {children}
    </CaseContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useCase() {
  const ctx = useContext(CaseContext);
  if (!ctx) throw new Error('useCase must be used inside <CaseProvider>');
  return ctx;
}
