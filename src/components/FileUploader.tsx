// TODO (اليوم 1): سحب أو اختيار حتى 3 ملفات، حد 50MB، عرض الاسم والحجم والامتداد

export const MAX_FILES = 3;
export const MAX_FILE_SIZE = 50 * 1024 * 1024;

interface Props {
  files: File[];
  onChange: (files: File[]) => void;
}

export default function FileUploader({ files, onChange }: Props) {
  return (
    <div>
      <input
        type="file"
        multiple
        onChange={(e) => onChange(Array.from(e.target.files ?? []).slice(0, MAX_FILES))}
      />
      <ul>
        {files.map((f) => (
          <li key={f.name}>
            {f.name} — {f.size} bytes
          </li>
        ))}
      </ul>
    </div>
  );
}
