import { describe, expect, it } from 'vitest';
import { analyzeDependencies, comparePackageVersions } from './dependencies';
import advisories from './vulnerableVersions.json';

describe('static package review', () => {
  it('contains about fifty package records', () => {
    expect(advisories.length).toBeGreaterThanOrEqual(50);
  });

  it('checks npm, Python, and Dart versions and flags vulnerable dependencies', () => {
    const review = analyzeDependencies([
      { path: 'package.json', content: '{"dependencies":{"lodash":"4.17.20"}}' },
      { path: 'requirements.txt', content: 'requests==2.30.0\n' },
      { path: 'pubspec.yaml', content: 'dependencies:\n  dio_http2_adapter: ^2.7.1\n' },
    ]);
    expect(review.findings.map((finding) => finding.filePath)).toEqual(['package.json', 'requirements.txt', 'pubspec.yaml']);
    expect(review.review).toEqual({ verified: 3, vulnerable: 3, unpinned: 0, malformedManifests: 0 });
  });

  it('does not flag patched versions and reports non-numeric ranges as unpinned', () => {
    const review = analyzeDependencies([
      { path: 'package.json', content: '{"dependencies":{"lodash":"4.17.21","axios":"latest"}}' },
    ]);
    expect(review.findings).toHaveLength(0);
    expect(review.review.unpinned).toBe(1);
    expect(review.review.malformedManifests).toBe(0);
  });

  it('surfaces malformed package manifests instead of treating them as a clean dependency scan', () => {
    const review = analyzeDependencies([{ path: 'package.json', content: '{"dependencies":' }]);
    expect(review.review.malformedManifests).toBe(1);
    expect(review.findings).toEqual([]);
  });

  it('compares version tuples rather than string order', () => {
    expect(comparePackageVersions('1.10.0', '1.9.9')).toBe(1);
    expect(comparePackageVersions('1.2.3', '1.2.3')).toBe(0);
    expect(comparePackageVersions('unknown', '1.0.0')).toBeUndefined();
  });

  it('uses branch-specific fixes instead of flagging already patched branches', () => {
    const files = [{ path: 'package.json', content: '{"dependencies":{"qs":"6.9.7","glob":"11.0.0","fast-xml-parser":"4.0.0"}}' }];
    expect(analyzeDependencies(files).findings.map((finding) => finding.snippet)).toEqual(['glob: 11.0.0']);
  });
});
