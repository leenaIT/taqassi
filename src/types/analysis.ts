// العقد المشترك — ما يتعدل إلا باتفاق بين العضوتين

export type Severity = 'low' | 'medium' | 'high';

export type EvidenceKind = 'image' | 'log' | 'python' | 'code' | 'other';
export type IntegrityStatus = 'verified' | 'mismatch' | 'unverified';
export type AnalysisStage = 'pre-hash' | 'analysis' | 'post-hash' | 'verification';
export type CaseAnalysisKind = 'image-metadata' | 'apache-log' | 'python-static' | 'code-security';

export interface CodeScanFinding {
  cwe: number;
  file: string | null;
  line: number | null;
  nca_control: string;
  reason_ar: string;
}

export interface SensitiveCodeFinding {
  file: string | null;
  line: number | null;
  rule_id: string;
}

export interface CodeScanToolStatus {
  status: string;
  message: string;
}

export type CodeScanToolName = 'semgrep' | 'gitleaks';

export interface CodeScanResponse {
  status: string;
  fileCount: number;
  files?: string[];
  tools: Record<CodeScanToolName, CodeScanToolStatus>;
  linked_findings: CodeScanFinding[];
  secrets_findings: SensitiveCodeFinding[];
  disclaimer_ar: string;
}

export interface CaseAnalysisRun {
  id: string;
  evidenceId: string;
  kind: CaseAnalysisKind;
  status: 'running' | 'completed' | 'failed';
  startedAt: string;
  completedAt?: string;
  summary?: string;
  error?: string;
}

export interface CaseAction {
  id: string;
  kind: 'case-created' | 'evidence-added' | 'analysis-started' | 'analysis-completed' | 'analysis-failed' | 'report-print-requested';
  timestamp: string;
  evidenceId?: string;
  description: string;
}

export interface CaseCodeScan {
  evidenceId: string;
  filename: string;
  status: 'completed' | 'partial' | 'failed';
  scannedAt: string;
  result?: CodeScanResponse;
  error?: string;
}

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
  addedAt?: string; // ISO
  analyzedAt?: string; // ISO; absent until an analysis is run
  error?: string; // ملف تالف أو غير مدعوم
  metadataStatus?: string;
  analysisStatus?: string;
}

export interface CaseResult {
  caseId?: string;
  caseName?: string;
  caseReference: string;
  caseDescription?: string;
  createdAt?: string;
  analystName?: string;
  analystNotes?: string;
  evidence: Evidence[];
  findings: Finding[];
  analysisRuns?: CaseAnalysisRun[];
  codeSecurityScans?: CaseCodeScan[];
  actions?: CaseAction[];
  limitations: string[];
  isDemo?: boolean;
  isSingleFile?: boolean;
}

export interface AnalyzeCaseInput {
  caseReference: string;
  caseName?: string;
  caseDescription?: string;
  analystName?: string;
  files: File[];
  expectedHashes?: Record<string, string>; // evidence id → SHA-256
  isDemo?: boolean;
  isSingleFile?: boolean;
  onStage?: (stage: AnalysisStage) => void | Promise<void>;
}
