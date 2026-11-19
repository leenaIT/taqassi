// العقد المشترك — ما يتعدل إلا باتفاق بين العضوتين

export type Severity = 'low' | 'medium' | 'high';

export type EvidenceKind = 'image' | 'log' | 'python' | 'other';
export type IntegrityStatus = 'verified' | 'mismatch' | 'unverified';
export type AnalysisStage = 'pre-hash' | 'analysis' | 'post-hash' | 'verification';

export interface HashSnapshot {
  sha256: string;
  calculatedAt: string; // ISO
}

export interface Finding {
  id: string;
  ruleId: string; // LOG-001 … CODE-003
  evidenceId: string; // يربط الـFinding بالملف الصحيح
  title: string;
  severity: Severity;
  interpretation: string;
  evidence: {
    lineNumbers?: number[];
    snippet?: string;
    sourceIp?: string;
    count?: number;
    timeframe?: string;
  };
  recommendation: string;
}

export interface Evidence {
  id: string;
  file: File;
  filename: string;
  size: number;
  extension: string;
  kind: EvidenceKind;
  preAnalysisHash?: HashSnapshot;
  postAnalysisHash?: HashSnapshot;
  integrityStatus: IntegrityStatus;
  expectedHash?: string;
  hashVerification?: 'match' | 'mismatch' | 'unverified';
  detectedType: string | null; // من Magic Bytes
  extensionMatch: boolean | null;
  metadata?: Record<string, unknown>;
  analyzedAt: string; // ISO
  error?: string; // ملف تالف أو غير مدعوم
  metadataStatus?: string;
  analysisStatus?: string;
}

export interface CaseResult {
  caseReference: string;
  analystName?: string;
  analystNotes?: string;
  evidence: Evidence[];
  findings: Finding[];
  limitations: string[];
  isDemo?: boolean;
}

export interface AnalyzeCaseInput {
  caseReference: string;
  analystName?: string;
  files: File[];
  expectedHashes?: Record<string, string>; // evidence id → SHA-256
  isDemo?: boolean;
  onStage?: (stage: AnalysisStage) => void | Promise<void>;
}
