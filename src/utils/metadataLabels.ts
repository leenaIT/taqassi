const LABELS: Record<string, string> = {
  cameraMake: 'الشركة المصنّعة',
  cameraModel: 'طراز الكاميرا',
  software: 'البرنامج',
  dateTime: 'التاريخ والوقت',
  dateTimeOriginal: 'تاريخ الالتقاط',
  dateTimeDigitized: 'تاريخ الرقمنة',
  userComment: 'تعليق الصورة',
  imageWidth: 'العرض (بكسل)',
  imageHeight: 'الارتفاع (بكسل)',
  imageDimensions: 'أبعاد الصورة',
  pixelWidth: 'العرض (بكسل)',
  pixelHeight: 'الارتفاع (بكسل)',
  iso: 'حساسية ISO',
  aperture: 'فتحة العدسة',
  exposureTime: 'زمن التعريض',
  gpsLatitude: 'خط العرض (GPS)',
  gpsLongitude: 'خط الطول (GPS)',
  gpsAltitudeMeters: 'الارتفاع عن سطح البحر (متر)',
};

export function metadataLabel(key: string): string {
  return LABELS[key] ?? key;
}
