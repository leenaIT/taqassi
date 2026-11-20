import advisories from './vulnerableVersions.json';
import type { ComplianceFinding, ComplianceSeverity, ProjectSourceFile } from './types';

interface Advisory {
  name: string;
  ecosystem: 'npm' | 'python' | 'pub';
  fixedBelow: string;
  severity: ComplianceSeverity;
  advisory: string;
}

interface Dependency {
  name: string;
  spec: string;
  ecosystem: Advisory['ecosystem'];
  file: ProjectSourceFile;
  lineNumber: number;
}

const advisoryList = advisories as Advisory[];

function compareVersions(left: string, right: string): number | undefined {
  const parse = (value: string) => value.match(/\d+/g)?.map(Number);
  const a = parse(left);
  const b = parse(right);
  if (!a?.length || !b?.length) return undefined;
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const delta = (a[index] ?? 0) - (b[index] ?? 0);
    if (delta) return Math.sign(delta);
  }
  return 0;
}

function versionCouldBeAffected(spec: string, fixedBelow: string): boolean | undefined {
  const lowerBound = spec.match(/\d+(?:\.\d+){0,3}(?:[+-][0-9A-Za-z.-]+)?/)?.[0];
  if (!lowerBound) return undefined;
  const comparison = compareVersions(lowerBound, fixedBelow);
  if (comparison === undefined) return undefined;
  return comparison < 0;
}

function parseDependencies(file: ProjectSourceFile): Dependency[] {
  const name = file.path.split('/').at(-1)?.toLowerCase();
  const dependencies: Dependency[] = [];
  if (name === 'package.json') {
    try {
      const manifest = JSON.parse(file.content) as Record<string, Record<string, unknown>>;
      for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
        const entries = manifest[section];
        if (!entries || typeof entries !== 'object') continue;
        for (const [packageName, spec] of Object.entries(entries)) {
          if (typeof spec !== 'string') continue;
          const lineNumber = file.content.split(/\r?\n/).findIndex((line) => line.includes(`"${packageName}"`));
          dependencies.push({ name: packageName.toLowerCase(), spec, ecosystem: 'npm', file, lineNumber: Math.max(1, lineNumber + 1) });
        }
      }
    } catch {
      return dependencies;
    }
  } else if (name === 'requirements.txt') {
    file.content.split(/\r?\n/).forEach((line, index) => {
      const cleaned = line.trim();
      if (!cleaned || cleaned.startsWith('#') || cleaned.startsWith('-')) return;
      const match = cleaned.match(/^([A-Za-z0-9_.-]+)\s*(.*)$/);
      if (match) dependencies.push({ name: match[1].toLowerCase(), spec: match[2], ecosystem: 'python', file, lineNumber: index + 1 });
    });
  } else if (name === 'pubspec.yaml') {
    file.content.split(/\r?\n/).forEach((line, index) => {
      const match = line.match(/^\s{2}([A-Za-z0-9_]+):\s*(.+?)\s*$/);
      if (match && !['sdk', 'flutter'].includes(match[1])) {
        dependencies.push({ name: match[1].toLowerCase(), spec: match[2].replace(/^['"]|['"]$/g, ''), ecosystem: 'pub', file, lineNumber: index + 1 });
      }
    });
  }
  return dependencies;
}

export function analyzeDependencies(files: ProjectSourceFile[]): {
  findings: Omit<ComplianceFinding, 'id'>[];
  review: { verified: number; vulnerable: number; unpinned: number; malformedManifests: number };
} {
  const dependencies = files.flatMap(parseDependencies);
  const findings: Omit<ComplianceFinding, 'id'>[] = [];
  let verified = 0;
  let vulnerable = 0;
  let unpinned = 0;
  const malformedManifests = files.filter((file) => file.path.split('/').at(-1)?.toLowerCase() === 'package.json')
    .filter((file) => {
      try {
        JSON.parse(file.content);
        return false;
      } catch {
        return true;
      }
    }).length;
  for (const dependency of dependencies) {
    const advisory = advisoryList.find((entry) => entry.name.toLowerCase() === dependency.name && entry.ecosystem === dependency.ecosystem);
    if (!advisory) continue;
    const affected = versionCouldBeAffected(dependency.spec, advisory.fixedBelow);
    if (affected === undefined) {
      unpinned += 1;
      continue;
    }
    verified += 1;
    if (!affected) continue;
    vulnerable += 1;
    const sourceLine = dependency.file.content.split(/\r?\n/)[dependency.lineNumber - 1]?.trim() ?? `${dependency.name} ${dependency.spec}`;
    findings.push({
      controlId: '2-7-2-10',
      ruleId: 'DEP-001',
      severity: advisory.severity,
      filePath: dependency.file.path,
      lineNumber: dependency.lineNumber,
      snippet: sourceLine,
      description: `${dependency.name} قد يكون دون النسخة المعالجة ${advisory.fixedBelow}. المرجع: ${advisory.advisory}.`,
      fixSuggestion: `راجع فرع النسخة المتوافق وحدّث ${dependency.name} إلى إصدار مصحح. هذه قاعدة ثابتة ولا تتحقق من التبعيات العابرة.`,
    });
  }
  return { findings, review: { verified, vulnerable, unpinned, malformedManifests } };
}

export function comparePackageVersions(left: string, right: string): number | undefined {
  return compareVersions(left, right);
}
