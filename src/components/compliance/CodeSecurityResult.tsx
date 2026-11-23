import type { CaseCodeScan } from '../../types/analysis';
import ComplianceReport from './ComplianceReport';

/** Keep a scan failure in one place, even when several records carry it. */
export default function CodeSecurityResult({ scan, error }: {
  scan?: CaseCodeScan;
  error?: string;
}) {
  const failure = error || (scan?.status === 'failed' ? scan.error : undefined);
  if (failure || scan?.status === 'failed') {
    return <p className="form-error" role="alert">{failure || 'تعذر إكمال فحص أمان الكود. حاول مجددًا.'}</p>;
  }
  if (scan?.result) {
    return <ComplianceReport result={scan.result} zipName={scan.filename} scannedAt={scan.scannedAt} />;
  }
  return <p className="muted">لم تُسجّل نتيجة فحص أمان الكود.</p>;
}
