import { flushSync } from 'react-dom';
import type { AnalysisStage } from '../types/analysis';

// Commit each real stage before its work starts, including the synchronous
// final comparison. A hidden tab must not pause the analysis.
export function showAnalysisStage(setStage: (stage: AnalysisStage) => void) {
  return async (stage: AnalysisStage) => {
    flushSync(() => setStage(stage));
    if (document.hidden) return;
    await new Promise<void>((resolve) => {
      function finish() {
        document.removeEventListener('visibilitychange', onVisibilityChange);
        resolve();
      }
      function onVisibilityChange() {
        if (!document.hidden) return;
        cancelAnimationFrame(frame);
        finish();
      }
      const frame = requestAnimationFrame(() => setTimeout(finish, 0));
      document.addEventListener('visibilitychange', onVisibilityChange);
    });
  };
}
