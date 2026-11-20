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
  malformedLineNumbers: number[];
}

const APACHE_LINE =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^\s"]+)\s+(.+?)\s+HTTP\/[\d.]+"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"[^"]*")?\s*$/;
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
  const day = Number(dayText);
  const year = Number(yearText);
  const hour = Number(hourText);
  const minute = Number(minuteText);
  const second = Number(secondText);
  const offsetHours = Number(offsetHour);
  const offsetMinutes = Number(offsetMinute);
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month];
  if (
    day < 1 || day > daysInMonth || hour > 23 || minute > 59 || second > 59
    || offsetHours > 23 || offsetMinutes > 59
  ) return null;

  const local = new Date(0);
  local.setUTCFullYear(year, month, day);
  local.setUTCHours(hour, minute, second, 0);
  const offset = (offsetHours * 60 + offsetMinutes) * (sign === '+' ? 1 : -1);
  const timestamp = local.getTime() - offset * 60_000;
  return Number.isFinite(timestamp) ? new Date(timestamp) : null;
}

export function parseApacheLog(text: string): ParsedLog {
  const entries: LogEntry[] = [];
  let malformedLines = 0;
  const malformedLineNumbers: number[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    if (!line.trim()) return;
    const match = APACHE_LINE.exec(line);
    if (!match) {
      malformedLines += 1;
      malformedLineNumbers.push(index + 1);
      return;
    }
    const [, ip, timestampText, method, path, statusText] = match;
    const timestamp = parseApacheTimestamp(timestampText);
    if (!timestamp) {
      malformedLines += 1;
      malformedLineNumbers.push(index + 1);
      return;
    }
    const status = Number(statusText);
    if (status < 100 || status > 599) {
      malformedLines += 1;
      malformedLineNumbers.push(index + 1);
      return;
    }
    entries.push({
      lineNumber: index + 1,
      ip,
      timestamp,
      method,
      path,
      status,
    });
  });
  return { entries, malformedLines, malformedLineNumbers };
}
