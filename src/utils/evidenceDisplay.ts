import type { Evidence, IntegrityStatus } from '../types/analysis';

const kindLabels: Record<Evidence['kind'], string> = {
  image: 'صورة', log: 'سجل Apache', python: 'ملف Python', code: 'أرشيف مشروع برمجي', other: 'ملف آخر',
};

export const integrityLabels: Record<IntegrityStatus, { title: string; description: string }> = {
  verified: { title: 'سلامة الدليل متحققة', description: 'تطابقت بصمتا SHA-256 قبل التحليل وبعده.' },
  mismatch: { title: 'بصمتا الدليل غير متطابقتين', description: 'اختلفت البصمتان قبل التحليل وبعده. راجع الملف قبل الاعتماد على النتائج.' },
  unverified: { title: 'لم يُتحقق من سلامة الدليل', description: 'تعذر حساب إحدى البصمتين أو كلتيهما.' },
};

export const referenceLabels = { match: 'مطابقة', mismatch: 'غير مطابقة', unverified: 'لم تُجرَ المقارنة' };
export const severityLabels = { high: 'مرتفع', medium: 'متوسط', low: 'منخفض' };

export function evidenceType(evidence: Evidence) {
  if (evidence.kind === 'code') return kindLabels.code;
  return evidence.detectedType ?? kindLabels[evidence.kind];
}

export function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}
