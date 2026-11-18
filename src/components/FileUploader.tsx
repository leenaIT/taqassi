import { useState } from 'react';
import { ACCEPTED_EXTENSIONS, MAX_FILES, MAX_FILE_SIZE } from '../constants/files';

interface Props {
  files: File[];
  onChange: (files: File[]) => void;
  disabled?: boolean;
}

function formatSize(bytes: number) {
  return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(0)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default function FileUploader({ files, onChange, disabled = false }: Props) {
  const [selectionNotice, setSelectionNotice] = useState('');
  const rejected = files.filter((file) => file.size > MAX_FILE_SIZE);
  const extensions = files.filter((file) => {
    const extension = file.name.split('.').pop()?.toLowerCase() ?? '';
    return !ACCEPTED_EXTENSIONS.includes(extension);
  });

  function addFiles(selected: FileList | null) {
    const incoming = Array.from(selected ?? []);
    const combined = [...files, ...incoming];
    if (combined.length > MAX_FILES) {
      setSelectionNotice(`الحد الأقصى 3 ملفات؛ لم تتم إضافة ${combined.length - MAX_FILES} ملف.`);
    } else {
      setSelectionNotice('');
    }
    onChange(combined.slice(0, MAX_FILES));
  }

  return (
    <div className="upload-area">
      <label className="upload-dropzone">
        <span className="upload-icon" aria-hidden="true">＋</span>
        <strong>اختر الملفات المراد فحصها</strong>
        <span>حتى 3 ملفات، بحد أقصى 50 MB لكل ملف</span>
        <span className="upload-formats">صور، سجلات Apache، ملفات Python، ومستندات/أرشيفات للتوثيق</span>
        <input
          type="file"
          multiple
          disabled={disabled || files.length >= MAX_FILES}
          accept={ACCEPTED_EXTENSIONS.map((extension) => `.${extension}`).join(',')}
          onChange={(event) => {
            addFiles(event.target.files);
            event.target.value = '';
          }}
        />
      </label>
      {selectionNotice && <p className="form-warning" role="status">{selectionNotice}</p>}
      {files.length > 0 && (
        <ul className="selected-files">
          {files.map((file, index) => (
            <li key={`${file.name}-${index}`}>
              <span className="file-type-mark" aria-hidden="true">
                {file.name.split('.').pop()?.slice(0, 4).toUpperCase() || 'FILE'}
              </span>
              <span className="file-description">
                <strong>{file.name}</strong>
                <small>{formatSize(file.size)}</small>
              </span>
              <button
                type="button"
                className="icon-button"
                aria-label={`إزالة ${file.name}`}
                disabled={disabled}
                onClick={() => onChange(files.filter((_, fileIndex) => fileIndex !== index))}
              >
                إزالة
              </button>
            </li>
          ))}
        </ul>
      )}
      {rejected.map((file) => (
        <p key={`size-${file.name}`} className="form-error">{file.name}: يتجاوز الحد الأقصى 50 MB.</p>
      ))}
      {extensions.map((file) => (
        <p key={`extension-${file.name}`} className="form-warning">
          {file.name}: الصيغة غير مدعومة للتحليل؛ ستُوثّق البصمة والتوقيع فقط.
        </p>
      ))}
      <p className="field-hint">لا تغادر الملفات هذا المتصفح. لا يُشغّل أي ملف.</p>
    </div>
  );
}
