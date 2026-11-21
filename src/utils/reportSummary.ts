import type { Evidence, EvidenceKind, Finding, Severity } from '../types/analysis';

const severityRank: Record<Severity, number> = { high: 3, medium: 2, low: 1 };
const limitationKinds: Array<{ kind: EvidenceKind; pattern: RegExp }> = [
  { kind: 'python', pattern: /\bpython\b/i },
  { kind: 'log', pattern: /السجلات|apache/i },
  { kind: 'image', pattern: /\bexif\b/i },
];

export interface SeverityCounts {
  high: number;
  medium: number;
  low: number;
}

export interface SuspiciousSourceSummary {
  sourceIp: string;
  behaviors: string[];
  severity: Severity;
  findingCount: number;
}

export interface RecommendationSummary {
  ruleId: string;
  title: string;
  recommendation: string;
  count: number;
}

export interface ReportSummary {
  severityCounts: SeverityCounts;
  suspiciousSources: SuspiciousSourceSummary[];
  orderedFindings: Finding[];
  recommendations: RecommendationSummary[];
  successfulLoginLines: number[];
  limitations: {
    general: string[];
    byEvidenceType: Record<EvidenceKind, string[]>;
  };
}

export interface ReportSummaryInput {
  findings: Finding[];
  evidence: Array<Pick<Evidence, 'kind'>>;
  limitations: string[];
}

function shortBehavior(title: string): string {
  const maxLength = 68;
  return title.length > maxLength ? `${title.slice(0, maxLength - 1).trimEnd()}…` : title;
}

function recommendationTitle(finding: Finding): string {
  return finding.ruleId === 'LOG-002' ? finding.title.split(':', 1)[0].trim() : finding.title;
}

export function groupSuspiciousSources(findings: Finding[]): SuspiciousSourceSummary[] {
  const grouped = new Map<string, SuspiciousSourceSummary & { firstIndex: number }>();
  findings.forEach((finding, index) => {
    const sourceIp = finding.evidence.sourceIp;
    if (!sourceIp) return;
    const source = grouped.get(sourceIp) ?? {
      sourceIp,
      behaviors: [],
      severity: finding.severity,
      findingCount: 0,
      firstIndex: index,
    };
    source.findingCount += 1;
    if (severityRank[finding.severity] > severityRank[source.severity]) source.severity = finding.severity;
    const behavior = shortBehavior(finding.title);
    if (!source.behaviors.includes(behavior)) source.behaviors.push(behavior);
    grouped.set(sourceIp, source);
  });

  return [...grouped.values()]
    .sort((left, right) =>
      severityRank[right.severity] - severityRank[left.severity]
      || right.findingCount - left.findingCount
      || left.firstIndex - right.firstIndex)
    .map(({ sourceIp, behaviors, severity, findingCount }) => ({
      sourceIp, behaviors, severity, findingCount,
    }));
}

export function sortFindingsBySeverity(findings: Finding[]): Finding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((left, right) =>
      severityRank[right.finding.severity] - severityRank[left.finding.severity]
      || left.index - right.index)
    .map(({ finding }) => finding);
}

export function summarizeRecommendations(findings: Finding[]): RecommendationSummary[] {
  const grouped = new Map<string, RecommendationSummary>();
  for (const finding of findings) {
    const key = JSON.stringify([finding.ruleId, finding.recommendation]);
    const recommendation = grouped.get(key);
    if (recommendation) {
      recommendation.count += 1;
      continue;
    }
    grouped.set(key, {
      ruleId: finding.ruleId,
      title: recommendationTitle(finding),
      recommendation: finding.recommendation,
      count: 1,
    });
  }
  return [...grouped.values()];
}

export function getSuccessfulLoginLines(findings: Finding[]): number[] {
  const lines = findings
    .filter((finding) => finding.ruleId === 'LOG-004')
    .map((finding) => /سطر الدخول الناجح\s+(\d+)/.exec(finding.interpretation)?.[1])
    .filter((line): line is string => line !== undefined)
    .map(Number);
  return [...new Set(lines)];
}

export function classifyLimitations(
  limitations: string[],
  evidenceKinds: EvidenceKind[],
): ReportSummary['limitations'] {
  const availableKinds = new Set(evidenceKinds);
  const result: ReportSummary['limitations'] = {
    general: [],
    byEvidenceType: { image: [], log: [], python: [], other: [] },
  };

  for (const limitation of limitations) {
    const category = limitationKinds.find(({ pattern }) => pattern.test(limitation))?.kind;
    if (!category) {
      result.general.push(limitation);
    } else if (availableKinds.has(category)) {
      result.byEvidenceType[category].push(limitation);
    }
  }
  return result;
}

export function buildReportSummary(result: ReportSummaryInput): ReportSummary {
  const severityCounts: SeverityCounts = { high: 0, medium: 0, low: 0 };
  result.findings.forEach(({ severity }) => { severityCounts[severity] += 1; });

  return {
    severityCounts,
    suspiciousSources: groupSuspiciousSources(result.findings),
    orderedFindings: sortFindingsBySeverity(result.findings),
    recommendations: summarizeRecommendations(result.findings),
    successfulLoginLines: getSuccessfulLoginLines(result.findings),
    limitations: classifyLimitations(result.limitations, result.evidence.map(({ kind }) => kind)),
  };
}
