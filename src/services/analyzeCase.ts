import type { AnalyzeCaseInput, CaseResult, Evidence, Finding, HashSnapshot } from '../types/analysis';
import { analyzeLog } from './analysis/logRules';
import { scanPython } from './analysis/codeRules';
import { detectFileSignature } from './forensics/fileSignature';
import { sha256, verifyHash } from './forensics/hashing';
import { extractImageMetadata } from './forensics/imageMetadata';
import { parseApacheLog } from './analysis/logParser';

async function captureHash(file: File): Promise<HashSnapshot | undefined> {
  try {
    return { sha256: await sha256(file), calculatedAt: new Date().toISOString() };
  } catch {
    return undefined;
  }
}

export async function analyzeCase(input: AnalyzeCaseInput): Promise<CaseResult> {
  const findings: Finding[] = [];
  const limitations = [
    'تُجرى جميع المعالجة داخل المتصفح؛ لا تُرفع الملفات أو نتائجها إلى خادم.',
    'الفحوصات مؤشرات محدودة للمراجعة وليست إثباتًا للاختراق أو صلاحية قانونية للدليل.',
    'لا يُشغّل أي ملف. فحص Python ساكن وقائم على أنماط محدودة وقد يفوّت حالات أو ينتج تطابقات غير ذات صلة.',
    'تحليل السجلات يدعم Apache Common/Combined فقط؛ لا تُفسر الأسطر غير المطابقة.',
    'استخراج EXIF محدود إلى وسوم الكاميرا والتاريخ والأبعاد وحقول GPS الشائعة في JPEG وPNG وWebP وTIFF؛ لا يشمل GIF. غياب البيانات لا يعني عدم وجود بيانات مخفية.',
    'توقيعات الملفات المفحوصة محدودة إلى JPEG وPNG وGIF وWebP وTIFF وPDF وZIP وملفات Windows التنفيذية.',
    'تطابق بصمتَي SHA-256 يثبت تطابق البايتات المقروءة قبل الفحص وبعده، ولا يثبت أصالة الملف أو سلامته قبل استلامه.',
  ];

  const evidence = input.files.map((file, index): Evidence => {
    const id = `ev-${index + 1}`;
    const extension = file.name.includes('.') ? file.name.split('.').pop()!.toLowerCase() : '';
    const kind = extension === 'py' ? 'python' : ['log', 'txt'].includes(extension) ? 'log' : ['jpg', 'jpeg', 'png', 'gif', 'webp', 'tif', 'tiff'].includes(extension) ? 'image' : 'other';
    return {
      id,
      file,
      filename: file.name,
      size: file.size,
      extension,
      kind,
      integrityStatus: 'unverified',
      expectedHash: input.expectedHashes?.[id],
      detectedType: null,
      extensionMatch: null,
      analyzedAt: new Date().toISOString(),
    };
  });

  await input.onStage?.('pre-hash');
  for (const item of evidence) {
    item.preAnalysisHash = await captureHash(item.file);
  }

  await input.onStage?.('analysis');
  for (const item of evidence) {
    const { id, file, kind, extension } = item;
    item.analyzedAt = new Date().toISOString();
    try {
      const signature = await detectFileSignature(file, extension);
      item.detectedType = signature.detectedType;
      item.extensionMatch = signature.extensionMatch;
      if (kind === 'image') {
        if (['JPEG image', 'PNG image', 'WebP image', 'TIFF image'].includes(signature.detectedType ?? '')) {
          item.metadata = (await extractImageMetadata(file)) ?? undefined;
          item.metadataStatus = item.metadata
            ? `تم استخراج وسوم EXIF النصية الشائعة من ${signature.detectedType}.`
            : `لم تُعثر على وسوم EXIF مدعومة في ${signature.detectedType} أو تعذر قراءتها.`;
        } else {
          item.metadataStatus = signature.detectedType
            ? 'لم يُنفّذ استخراج EXIF لهذه الصيغة.'
            : 'تعذر تحديد توقيع الصورة؛ لم تُستخرج بيانات EXIF.';
        }
      }
      if (kind === 'log' || kind === 'python') {
        if (signature.detectedType) {
          item.analysisStatus = 'لم يُحلّل المحتوى كنص؛ توقيع الملف يشير إلى صيغة غير نصية.';
        } else if (file.size > 10 * 1024 * 1024) {
          item.error = 'تجاوز الملف حد 10 MB المخصص لقراءة النص؛ تم حساب البصمة فقط.';
        } else {
          const text = await file.text();
          if (kind === 'log') {
            const parsed = parseApacheLog(text);
            findings.push(...analyzeLog(text, id));
            const malformedLineNumbers = parsed.malformedLineNumbers.length
              ? ` (الأسطر: ${parsed.malformedLineNumbers.slice(0, 10).join('، ')}${
                parsed.malformedLineNumbers.length > 10
                  ? `، و ${parsed.malformedLineNumbers.length - 10} أخرى`
                  : ''
              })`
              : '';
            item.analysisStatus = parsed.entries.length
              ? `قُرئت ${parsed.entries.length} أسطر Apache صالحة؛ تعذر تفسير ${parsed.malformedLines} سطر${malformedLineNumbers}.`
              : `لم يُعثر على أسطر Apache صالحة؛ تعذر تفسير ${parsed.malformedLines} سطر${malformedLineNumbers}.`;
          } else {
            const codeFindings = scanPython(text, id);
            findings.push(...codeFindings);
            item.analysisStatus = `اكتمل الفحص الساكن المحدود؛ ${codeFindings.length} مؤشر للمراجعة. لم يُشغّل الملف.`;
          }
        }
      } else if (kind === 'other') {
        item.analysisStatus = 'تم توثيق الملف فقط؛ محتواه خارج نطاق محركات التحليل المحدودة.';
      } else if (kind === 'image') {
        item.analysisStatus = 'تم توثيق الملف. لا يشمل الفحص تحليلًا للمحتوى المرئي أو اكتشافًا للبرمجيات الضارة.';
      }
    } catch (error) {
      item.error = error instanceof Error ? `تعذر فحص هذا الملف: ${error.message}` : 'تعذر قراءة الملف أو فحصه.';
    }
  }

  await input.onStage?.('post-hash');
  for (const item of evidence) {
    item.postAnalysisHash = await captureHash(item.file);
  }

  await input.onStage?.('verification');
  for (const item of evidence) {
    const before = item.preAnalysisHash?.sha256;
    const after = item.postAnalysisHash?.sha256;
    if (before && after) {
      item.integrityStatus = before === after ? 'verified' : 'mismatch';
    }
    if (item.expectedHash) {
      item.hashVerification = before ? verifyHash(before, item.expectedHash) : 'unverified';
    }
  }

  return {
    caseReference: input.caseReference,
    analystName: input.analystName,
    evidence,
    findings,
    limitations,
    isDemo: input.isDemo,
  };
}
