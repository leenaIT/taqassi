const LABELS: Record<string, string> = {
  cameraMake: 'الشركة المصنّعة',
  cameraModel: 'طراز الكاميرا',
  software: 'البرنامج',
  dateTime: 'التاريخ والوقت',
  dateTimeOriginal: 'تاريخ الالتقاط',
  userComment: 'تعليق الصورة',
  imageWidth: 'عرض الصورة',
  imageHeight: 'ارتفاع الصورة',
  pixelWidth: 'العرض بالبكسل',
  pixelHeight: 'الارتفاع بالبكسل',
  gpsLatitude: 'خط العرض (GPS)',
  gpsLongitude: 'خط الطول (GPS)',
  gpsAltitudeMeters: 'الارتفاع عن سطح البحر (متر)',
};

export function metadataLabel(key: string): string {
  return LABELS[key] ?? key;
}
