/// <reference lib="webworker" />
import { analyzeProjectFiles } from './analyze';
import { extractProjectArchive } from './archive';
import type { WorkerMessage } from './types';

interface ScanRequest {
  type: 'scan';
  data: ArrayBuffer;
  projectName: string;
}

self.onmessage = async (event: MessageEvent<ScanRequest>) => {
  if (event.data?.type !== 'scan') return;
  try {
    const extracted = await extractProjectArchive(event.data.data, (percent, message) => {
      const progress: WorkerMessage = { type: 'progress', percent, message };
      self.postMessage(progress);
    });
    const result = analyzeProjectFiles(extracted.files, event.data.projectName, extracted.skippedFileCount);
    self.postMessage({ type: 'progress', percent: 95, message: 'حساب النتائج وتجهيز التقرير' } satisfies WorkerMessage);
    self.postMessage({ type: 'complete', result } satisfies WorkerMessage);
  } catch (error) {
    self.postMessage({ type: 'error', message: error instanceof Error ? error.message : 'تعذر تحليل الأرشيف.' } satisfies WorkerMessage);
  }
};
