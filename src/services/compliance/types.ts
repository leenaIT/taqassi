export type ControlId = '2-2' | '2-8' | '2-15' | '2-7-2-10';
export type ComplianceSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface ProjectSourceFile {
  path: string;
  content: string;
}

export interface ComplianceFinding {
  id: string;
  controlId: ControlId;
  ruleId: string;
  severity: ComplianceSeverity;
  filePath: string;
  lineNumber: number;
  snippet: string;
  description: string;
  fixSuggestion: string;
}

export interface ControlResult {
  id: ControlId;
  title: string;
  score: number | null;
  status: 'compliant' | 'partial' | 'noncompliant' | 'not-assessed';
  passedWeight: number;
  applicableWeight: number;
  applicableRules: number;
  passedRules: number;
}

export interface ComplianceResult {
  projectName: string;
  scannedAt: string;
  controls: ControlResult[];
  overallScore: number | null;
  overallLabel: string;
  findings: ComplianceFinding[];
  scannedFileCount: number;
  skippedFileCount: number;
  dependencyReview: { verified: number; vulnerable: number; unpinned: number; malformedManifests: number };
  limitations: string[];
}

export type WorkerMessage =
  | { type: 'progress'; percent: number; message: string }
  | { type: 'complete'; result: ComplianceResult }
  | { type: 'error'; message: string };
