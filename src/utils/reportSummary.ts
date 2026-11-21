import type { Evidence, EvidenceKind, Finding, Severity } from '../types/analysis';
import { getSuccessfulLoginLine } from '../services/analysis/logRules';

const severityRank: Record<Severity, number> = { high: 3, medium: 2, low: 1 };
const limitationKinds: Array<{ kind: EvidenceKind; pattern: RegExp }> = [
  { kind: 'python', pattern: /\bpython\b/i },
  { kind: 'log', pattern: /السجلات|apache/i },
  { kind: 'image', pattern: /\bexif\b/i },
  { kind: 'code', pattern: /أمان الكود|semgrep|gitleaks|zip/i },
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

export interface SourceTimelineEvent {
  findingId: string;
  lineNumber: number;
  title: string;
  severity: Severity;
}

export interface SourceTimeline {
  sourceIp: string;
  events: SourceTimelineEvent[];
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
  sourceTimelines: SourceTimeline[];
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

type BehaviorKind = 'sensitive-paths' | 'injection-types' | 'title';
interface BehaviorBucket {
  kind: BehaviorKind;
  values: Set<string>;
}

interface SourceAccumulator {
  sourceIp: string;
  severity: Severity;
  findingCount: number;
  firstIndex: number;
  behaviorOrder: string[];
  behaviorBuckets: Map<string, BehaviorBucket>;
}

function addBehavior(source: SourceAccumulator, key: string, kind: BehaviorKind, value: string): void {
  let bucket = source.behaviorBuckets.get(key);
  if (!bucket) {
    bucket = { kind, values: new Set() };
    source.behaviorBuckets.set(key, bucket);
    source.behaviorOrder.push(key);
  }
  bucket.values.add(value);
}

function sensitivePath(title: string): string {
  const separator = title.indexOf(':');
  return separator < 0 ? title : title.slice(separator + 1).trim();
}

function injectionType(finding: Finding): string {
  const encodedType = /-LOG-005-\d+-(.+)$/.exec(finding.id)?.[1];
  if (encodedType) {
    try {
      return decodeURIComponent(encodedType);
    } catch {
      return encodedType;
    }
  }
  return /رُصد\s+نمط\s+(.+?)\s+في\s+/u.exec(finding.interpretation)?.[1] ?? 'غير محدد';
}

function sourceBehaviors(source: SourceAccumulator): string[] {
  return source.behaviorOrder.flatMap((key) => {
    const bucket = source.behaviorBuckets.get(key);
    if (!bucket) return [];
    const values = [...bucket.values];
    if (bucket.kind === 'sensitive-paths') return [`مسارات حساسة (${values.length})`];
    if (bucket.kind === 'injection-types') {
      const visibleTypes = values.slice(0, 2).join('، ');
      return [`نمط حقن (أنواع: ${visibleTypes}${values.length > 2 ? '…' : ''})`];
    }
    return values.slice(0, 1);
  });
}

export function groupSuspiciousSources(findings: Finding[]): SuspiciousSourceSummary[] {
  const grouped = new Map<string, SourceAccumulator>();
  findings.forEach((finding, index) => {
    const sourceIp = finding.evidence.sourceIp;
    if (!sourceIp) return;
    const source = grouped.get(sourceIp) ?? {
      sourceIp,
      severity: finding.severity,
      findingCount: 0,
      firstIndex: index,
      behaviorOrder: [],
      behaviorBuckets: new Map<string, BehaviorBucket>(),
    };
    source.findingCount += 1;
    if (severityRank[finding.severity] > severityRank[source.severity]) source.severity = finding.severity;
    if (finding.ruleId === 'LOG-002') {
      addBehavior(source, 'LOG-002', 'sensitive-paths', sensitivePath(finding.title));
    } else if (finding.ruleId === 'LOG-005') {
      addBehavior(source, 'LOG-005', 'injection-types', injectionType(finding));
    } else {
      const behavior = shortBehavior(finding.title);
      addBehavior(source, `title:${behavior}`, 'title', behavior);
    }
    grouped.set(sourceIp, source);
  });

  return [...grouped.values()]
    .sort((left, right) =>
      severityRank[right.severity] - severityRank[left.severity]
      || right.findingCount - left.findingCount
      || left.firstIndex - right.firstIndex)
    .map((source) => ({
      sourceIp: source.sourceIp,
      behaviors: sourceBehaviors(source),
      severity: source.severity,
      findingCount: source.findingCount,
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

export function groupSourceTimelines(findings: Finding[]): SourceTimeline[] {
  const grouped = new Map<string, Array<{ event: SourceTimelineEvent; index: number }>>();
  findings.forEach((finding, index) => {
    const sourceIp = finding.evidence.sourceIp;
    if (!sourceIp) return;
    const events = grouped.get(sourceIp) ?? [];
    grouped.set(sourceIp, events);

    const lineNumbers = (finding.evidence.lineNumbers ?? []).filter(Number.isFinite);
    if (!lineNumbers.length) return;
    events.push({
      event: {
        findingId: finding.id,
        lineNumber: Math.min(...lineNumbers),
        title: finding.title,
        severity: finding.severity,
      },
      index,
    });
  });

  return [...grouped.entries()].map(([sourceIp, events]) => ({
    sourceIp,
    events: events
      .sort((left, right) => left.event.lineNumber - right.event.lineNumber || left.index - right.index)
      .map(({ event }) => event),
  }));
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
    .map(getSuccessfulLoginLine)
    .filter((line): line is number => line !== null);
  return [...new Set(lines)];
}

export function classifyLimitations(
  limitations: string[],
  evidenceKinds: EvidenceKind[],
): ReportSummary['limitations'] {
  const availableKinds = new Set(evidenceKinds);
  const result: ReportSummary['limitations'] = {
    general: [],
    byEvidenceType: { image: [], log: [], python: [], code: [], other: [] },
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
    sourceTimelines: groupSourceTimelines(result.findings),
    orderedFindings: sortFindingsBySeverity(result.findings),
    recommendations: summarizeRecommendations(result.findings),
    successfulLoginLines: getSuccessfulLoginLines(result.findings),
    limitations: classifyLimitations(result.limitations, result.evidence.map(({ kind }) => kind)),
  };
}
