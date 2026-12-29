// Translations. The English text itself is the key, so a missing translation
// simply shows English.
import ru from '../i18n/ru.js';

export const languages = { en: 'English', ru: 'Русский' };
const dictionaries = { ru };

function detect() {
  let saved = null;
  try { saved = localStorage.getItem('sowa.lang'); } catch { /* storage disabled */ }
  if (saved in languages) return saved;
  // The first language of the browser that is available
  for (const l of navigator.languages || [navigator.language || 'en']) {
    if (/^(ru|be|kk)\b/i.test(l)) return 'ru';
    if (/^en\b/i.test(l)) return 'en';
  }
  return 'en';
}

export const lang = detect();
document.documentElement.lang = lang;

export function setLanguage(code) {
  if (code === lang || !(code in languages)) return;
  try { localStorage.setItem('sowa.lang', code); } catch { /* not remembered */ }
  location.reload();
}

const dict = dictionaries[lang] || null;
const rules = new Intl.PluralRules(lang);

function fill(text, params) {
  return params ? text.replace(/\{(\w+)\}/g, (m, key) => (key in params ? params[key] : m)) : text;
}

// t inserts values into a translated text: '{n} of {total}'
export function t(text, params) {
  return fill(dict?.texts[text] ?? text, params);
}

// tn(5, '{n} rule|{n} rules') picks the plural form for n
export function tn(n, forms, params) {
  const translated = dict?.plurals[forms];
  const list = (translated || forms).split('|');
  const order = translated && list.length === 3 ? ['one', 'few', 'many'] : ['one', 'other'];
  const index = order.indexOf(rules.select(n));
  const number = new Intl.NumberFormat(lang).format(n);
  return fill(list[index < 0 ? list.length - 1 : index], { n: number, ...params });
}

// tServer translates messages of the server. They may consist of several
// parts, so every pattern that matches is applied.
export function tServer(message) {
  if (!message) return message;
  let text = message;
  for (const [pattern, replacement] of dict?.server || []) text = text.replace(pattern, replacement);
  // Addresses at the beginning stay as they are
  return /^\S*[.:/]/.test(text) ? text : text[0].toUpperCase() + text.slice(1);
}
