import type { ScheduleFrequency, ScheduleRecord } from './types';

export const SCHEDULE_FREQUENCIES: ScheduleFrequency[] = ['once', 'daily', 'weekly', 'monthly'];

export class ScheduleError extends Error {
  readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = 'ScheduleError';
    this.status = status;
  }
}

export function parseClock(value: unknown, field: string): string {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(text) && text !== '24:00') {
    throw new ScheduleError(`${field} must be HH:MM (24-hour clock)`);
  }
  return text;
}

function clockMinutes(value: string): number {
  if (value === '24:00') return 24 * 60;
  const [h, m] = value.split(':').map(Number);
  return h * 60 + m;
}

// A window is half-open [start, end). Overnight windows wrap past midnight.
export function isWithinWindow(windowStart: string, windowEnd: string, now: Date): boolean {
  const minutes = now.getHours() * 60 + now.getMinutes();
  const start = clockMinutes(windowStart);
  const end = clockMinutes(windowEnd);
  if (start === end) return true;
  if (start < end) return minutes >= start && minutes < end;
  return minutes >= start || minutes < end;
}

export function parseTimeOfDay(value: unknown): { hours: number; minutes: number } {
  const text = parseClock(value, 'timeOfDay');
  if (text === '24:00') throw new ScheduleError('timeOfDay must be between 00:00 and 23:59');
  const [hours, minutes] = text.split(':').map(Number);
  return { hours, minutes };
}

export function parseWeekday(value: unknown): number {
  const day = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(day) || day < 0 || day > 6) {
    throw new ScheduleError('weekday must be an integer from 0 (Sunday) to 6 (Saturday)');
  }
  return day;
}

export function parseDayOfMonth(value: unknown): number {
  const day = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(day) || day < 1 || day > 31) {
    throw new ScheduleError('dayOfMonth must be an integer from 1 to 31');
  }
  return day;
}

export function parseMaxDurationSeconds(value: unknown): number {
  const seconds = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86400) {
    throw new ScheduleError('maxDurationSeconds must be an integer from 1 to 86400');
  }
  return seconds;
}

function withTime(base: Date, hours: number, minutes: number): Date {
  const next = new Date(base.getTime());
  next.setHours(hours, minutes, 0, 0);
  return next;
}

// Returns the first scheduled instant strictly after `from`.
export function computeNextRunAt(
  schedule: Pick<
    ScheduleRecord,
    'frequency' | 'scheduledAt' | 'timeOfDay' | 'weekday' | 'dayOfMonth'
  >,
  from: Date,
): string | undefined {
  if (schedule.frequency === 'once') {
    if (!schedule.scheduledAt) return undefined;
    const at = new Date(schedule.scheduledAt);
    if (Number.isNaN(at.getTime())) return undefined;
    return at.getTime() > from.getTime() ? at.toISOString() : undefined;
  }
  const time = parseTimeOfDay(schedule.timeOfDay);
  if (schedule.frequency === 'daily') {
    let candidate = withTime(from, time.hours, time.minutes);
    if (candidate.getTime() <= from.getTime()) {
      candidate = new Date(candidate.getTime());
      candidate.setDate(candidate.getDate() + 1);
    }
    return candidate.toISOString();
  }
  if (schedule.frequency === 'weekly') {
    const weekday = parseWeekday(schedule.weekday);
    const candidate = withTime(from, time.hours, time.minutes);
    let delta = (weekday - candidate.getDay() + 7) % 7;
    if (delta === 0 && candidate.getTime() <= from.getTime()) delta = 7;
    candidate.setDate(candidate.getDate() + delta);
    return candidate.toISOString();
  }
  const dayOfMonth = parseDayOfMonth(schedule.dayOfMonth);
  const buildMonth = (year: number, month: number): Date => {
    const lastDay = new Date(year, month + 1, 0).getDate();
    const day = Math.min(dayOfMonth, lastDay);
    return new Date(year, month, day, time.hours, time.minutes, 0, 0);
  };
  let candidate = buildMonth(from.getFullYear(), from.getMonth());
  if (candidate.getTime() <= from.getTime()) {
    candidate = buildMonth(from.getFullYear(), from.getMonth() + 1);
  }
  return candidate.toISOString();
}

export function validateScheduleTiming(input: {
  frequency?: unknown;
  scheduledAt?: unknown;
  timeOfDay?: unknown;
  weekday?: unknown;
  dayOfMonth?: unknown;
  windowStart?: unknown;
  windowEnd?: unknown;
  maxDurationSeconds?: unknown;
}): {
  frequency: ScheduleFrequency;
  scheduledAt?: string;
  timeOfDay?: string;
  weekday?: number;
  dayOfMonth?: number;
  windowStart: string;
  windowEnd: string;
  maxDurationSeconds: number;
} {
  const frequency = input.frequency as ScheduleFrequency;
  if (!SCHEDULE_FREQUENCIES.includes(frequency)) {
    throw new ScheduleError('frequency must be once, daily, weekly, or monthly');
  }
  const windowStart = parseClock(input.windowStart, 'windowStart');
  const windowEnd = parseClock(input.windowEnd, 'windowEnd');
  if (windowStart === '24:00') throw new ScheduleError('windowStart must be between 00:00 and 23:59');
  const maxDurationSeconds = parseMaxDurationSeconds(input.maxDurationSeconds);
  if (frequency === 'once') {
    const raw = typeof input.scheduledAt === 'string' ? input.scheduledAt.trim() : '';
    const date = new Date(raw);
    if (!raw || Number.isNaN(date.getTime())) {
      throw new ScheduleError('scheduledAt must be a valid ISO date-time for a once schedule');
    }
    return { frequency, scheduledAt: date.toISOString(), windowStart, windowEnd, maxDurationSeconds };
  }
  const timeRaw = input.timeOfDay;
  const timeText = parseClock(timeRaw, 'timeOfDay');
  if (timeText === '24:00') throw new ScheduleError('timeOfDay must be between 00:00 and 23:59');
  const base = { frequency, timeOfDay: timeText, windowStart, windowEnd, maxDurationSeconds } as {
    frequency: ScheduleFrequency;
    timeOfDay: string;
    weekday?: number;
    dayOfMonth?: number;
    windowStart: string;
    windowEnd: string;
    maxDurationSeconds: number;
  };
  if (frequency === 'weekly') base.weekday = parseWeekday(input.weekday);
  if (frequency === 'monthly') base.dayOfMonth = parseDayOfMonth(input.dayOfMonth);
  return base;
}
