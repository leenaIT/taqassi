import { imageMetadataFields } from '../utils/imageMetadataDisplay';

export default function ImageMetadataGrid({
  metadata,
  includeDimensions = true,
  emptyMessage,
}: {
  metadata: Record<string, unknown>;
  includeDimensions?: boolean;
  emptyMessage?: string;
}) {
  const fields = imageMetadataFields(metadata, includeDimensions);
  if (!fields.length) return emptyMessage ? <p className="muted">{emptyMessage}</p> : null;

  return (
    <dl className="image-exif-grid">
      {fields.map((field) => (
        <div key={field.key}>
          <dt>{field.label}</dt>
          <dd dir={field.direction}>{field.value}</dd>
        </div>
      ))}
    </dl>
  );
}
