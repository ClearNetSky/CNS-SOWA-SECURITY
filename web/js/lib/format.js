// Locale-aware formatting of numbers, times and durations
import { lang, t, tn } from './i18n.js';

const integer = new Intl.NumberFormat(lang);
const compactFormat = new Intl.NumberFormat(lang, { notation: 'compact', maximumFractionDigits: 1 });
const percentFormat = new Intl.NumberFormat(lang, { style: 'percent', maximumFractionDigits: 1 });
const decimal = new Intl.NumberFormat(lang, { maximumFractionDigits: 1 });
const relative = new Intl.RelativeTimeFormat(lang, { numeric: 'auto' });
// The clock follows the region of the browser, not the language of the page
const { hourCycle } = new Intl.DateTimeFormat(navigator.language, { hour: 'numeric' }).resolvedOptions();
const hour = hourCycle === 'h23' ? '2-digit' : 'numeric';
const clock = new Intl.DateTimeFormat(lang, { hour, minute: '2-digit', hourCycle });
const clockSeconds = new Intl.DateTimeFormat(lang, { hour, minute: '2-digit', second: '2-digit', hourCycle });
const dayMonth = new Intl.DateTimeFormat(lang, { day: 'numeric', month: 'short' });
const weekdayDay = new Intl.DateTimeFormat(lang, { weekday: 'short', day: 'numeric', month: 'short' });
const full = new Intl.DateTimeFormat(lang, { dateStyle: 'medium', timeStyle: 'medium', hourCycle });
const date = new Intl.DateTimeFormat(lang, { dateStyle: 'long' });

export const number = (n) => integer.format(n || 0);
export const compact = (n) => (Math.abs(n || 0) < 10000 ? integer.format(n || 0) : compactFormat.format(n));
export const percent = (part, whole) => percentFormat.format(whole ? part / whole : 0);

export function ms(value) {
  if (value == null) return '—';
  if (value < 1) return t('<1 ms');
  if (value >= 1000) return t('{n} s', { n: decimal.format(value / 1000) });
  return t('{n} ms', { n: value < 10 ? decimal.format(value) : integer.format(Math.round(value)) });
}

// Times arrive as unix seconds or ISO strings; Go's zero time counts as none
export function toDate(value) {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(typeof value === 'number' ? value * 1000 : value);
  return Number.isNaN(d.getTime()) || d.getFullYear() < 1980 ? null : d;
}

export const time = (value) => { const d = toDate(value); return d ? clock.format(d) : '—'; };
export const timeSeconds = (value) => { const d = toDate(value); return d ? clockSeconds.format(d) : '—'; };
export const day = (value) => { const d = toDate(value); return d ? dayMonth.format(d) : '—'; };
export const weekday = (value) => { const d = toDate(value); return d ? weekdayDay.format(d) : '—'; };
export const dateTime = (value) => { const d = toDate(value); return d ? full.format(d) : '—'; };
export const longDate = (value) => { const d = toDate(value); return d ? date.format(d) : '—'; };
export const sameDay = (a, b) => toDate(a)?.toDateString() === toDate(b)?.toDateString();

export function ago(value) {
  const d = toDate(value);
  if (!d) return t('never');
  const seconds = (d - Date.now()) / 1000;
  const abs = Math.abs(seconds);
  if (abs < 45) return t('just now');
  for (const [unit, size, limit] of [['minute', 60, 3600], ['hour', 3600, 86400], ['day', 86400, 30 * 86400], ['month', 30 * 86400, 365 * 86400]]) {
    if (abs < limit) return relative.format(Math.round(seconds / size) || Math.sign(seconds), unit);
  }
  return relative.format(Math.round(seconds / (365 * 86400)), 'year');
}

// duration: 93784 → "1 d 2 h", 95 → "1 min 35 s"
export function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  const units = [[t('d'), 86400], [t('h'), 3600], [t('min'), 60], [t('s'), 1]];
  const start = units.findIndex(([, size]) => s >= size);
  if (start < 0) return `0 ${t('s')}`;
  const [name, size] = units[start];
  const next = units[start + 1];
  const rest = next ? Math.floor((s % size) / next[1]) : 0;
  return `${Math.floor(s / size)} ${name}` + (rest ? ` ${rest} ${next[0]}` : '');
}

export { readable as domain } from './punycode.js';
export const rules = (n) => tn(n, '{n} rule|{n} rules');
export const megabytes = (n) => t('{n} MB', { n: decimal.format(n) });
