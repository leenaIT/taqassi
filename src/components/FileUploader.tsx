import { useState } from 'react';
import { ACCEPTED_EXTENSIONS, MAX_FILES, MAX_FILE_SIZE } from '../constants/files';
import { formatSize } from '../utils/evidenceDisplay';

interface Props {
  files: File[];
  onChange: (files: File[]) => void;
  disabled?: boolean;
  maxFiles?: number;
}

export default function FileUploader({ files, onChange, disabled = false, maxFiles = MAX_FILES }: Props) {
  const [selectionNotice, setSelectionNotice] = useState('');
  const rejected = files.filter((file) => file.size > MAX_FILE_SIZE);
  const extensions = files.filter((file) => {
    const extension = file.name.split('.').pop()?.toLowerCase() ?? '';
    return !ACCEPTED_EXTENSIONS.includes(extension);
  });

  function addFiles(selected: FileList | null) {
    if (disabled || !selected?.length) return;
    const incoming = Array.from(selected ?? []);
    const combined = [...files, ...incoming];
    if (combined.length > maxFiles) {
      setSelectionNotice(`الحد الأقصى ${maxFiles} ${maxFiles === 1 ? 'ملف' : 'ملفات'}؛ لم تتم إضافة ${combined.length - maxFiles} ملف.`);
    } else {
      setSelectionNotice('');
    }
    onChange(combined.slice(0, maxFiles));
  }

  return (
    <div className="upload-area">
      <label className="upload-dropzone"
        data-full={files.length >= maxFiles || undefined}
        onDragOver={(event) => {
          event.preventDefault();
          event.dataTransfer.dropEffect = disabled || files.length >= MAX_FILES ? 'none' : 'copy';
        }}
        onDrop={(event) => {
          event.preventDefault();
          addFiles(event.dataTransfer.files);
        }}
      >
        <span className="upload-icon" aria-hidden="true">＋</span>
        <strong>{files.length >= maxFiles ? 'أُضيف الحد الأقصى من الملفات' : 'اسحب الملفات هنا أو اخترها'}</strong>
        <span>{maxFiles === 1 ? 'ملف واحد، بحد أقصى 50 MB' : `حتى ${maxFiles} ملفات، بحد أقصى 50 MB لكل ملف`}</span>
        <input
          type="file"
          multiple={maxFiles > 1}
          aria-label="اختر ملفات الأدلة"
          disabled={disabled || files.length >= maxFiles}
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
                <strong><bdi>{file.name}</bdi></strong>
                <small dir="ltr">{formatSize(file.size)}</small>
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
      {rejected.map((file, index) => (
        <p key={`size-${index}`} className="form-error" role="alert"><bdi>{file.name}</bdi>: يتجاوز حد 50 MB. أزله للمتابعة.</p>
      ))}
      {extensions.map((file, index) => (
        <p key={`extension-${index}`} className="form-warning">
          <bdi>{file.name}</bdi>: ستُوثّق البصمة والتوقيع دون تحليل المحتوى.
        </p>
      ))}
    </div>
  );
}
