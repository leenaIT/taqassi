// المسؤولة: العضوة الثانية
// TODO: صيغتا Apache Combined وCommon — IP, Timestamp, Method, Path, Status, رقم السطر
// الأسطر التالفة تنعدّ بدل ما يتوقف الـParser

export interface LogEntry {
  lineNumber: number;
  ip: string;
  timestamp: Date;
  method: string;
  path: string;
  status: number;
}

export interface ParsedLog {
  entries: LogEntry[];
  malformedLines: number;
}

export function parseApacheLog(_text: string): ParsedLog {
  return { entries: [], malformedLines: 0 };
}
