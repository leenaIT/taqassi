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

const APACHE_LINE =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(.+?)\s+HTTP\/[\d.]+"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"[^"]*")?\s*$/;
const MONTHS: Record<string, number> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

function parseApacheTimestamp(value: string): Date | null {
  const match = /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(value);
  if (!match) return null;
  const [, dayText, monthName, yearText, hourText, minuteText, secondText, sign, offsetHour, offsetMinute] = match;
  const month = MONTHS[monthName];
  if (month === undefined) return null;
  const offset = (Number(offsetHour) * 60 + Number(offsetMinute)) * (sign === '+' ? 1 : -1);
  const timestamp = Date.UTC(
    Number(yearText),
    month,
    Number(dayText),
    Number(hourText),
    Number(minuteText),
    Number(secondText),
  ) - offset * 60_000;
  const date = new Date(timestamp);
  return Number.isFinite(date.getTime()) ? date : null;
}

export function parseApacheLog(text: string): ParsedLog {
  const entries: LogEntry[] = [];
  let malformedLines = 0;
  text.split(/\r?\n/).forEach((line, index) => {
    if (!line.trim()) return;
    const match = APACHE_LINE.exec(line);
    if (!match) {
      malformedLines += 1;
      return;
    }
    const [, ip, timestampText, method, path, statusText] = match;
    const timestamp = parseApacheTimestamp(timestampText);
    if (!timestamp) {
      malformedLines += 1;
      return;
    }
    entries.push({
      lineNumber: index + 1,
      ip,
      timestamp,
      method,
      path,
      status: Number(statusText),
    });
  });
  return { entries, malformedLines };
}
