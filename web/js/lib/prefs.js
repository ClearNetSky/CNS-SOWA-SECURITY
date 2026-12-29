// Appearance and language, plus the frame of the pages without navigation
import { h } from './dom.js';
import { lang, languages, setLanguage, t } from './i18n.js';
import { button, menu } from './ui.js';

function theme() {
  try { return localStorage.getItem('sowa.theme') || 'auto'; } catch { return 'auto'; }
}

function setTheme(value) {
  try {
    if (value === 'auto') localStorage.removeItem('sowa.theme'); else localStorage.setItem('sowa.theme', value);
  } catch { /* not remembered */ }
  dispatchEvent(new Event('sowa:theme'));
}

export const themeItems = () => [
  ['auto', t('Like the system'), 'monitor'], ['dark', t('Dark'), 'moon'], ['light', t('Light'), 'sun'],
].map(([value, label, icon]) => ({ label, icon, checked: theme() === value, onClick: () => setTheme(value) }));

export const languageItems = () => Object.entries(languages).map(([code, label]) =>
  ({ label, icon: 'language', checked: code === lang, onClick: () => setLanguage(code) }));

// Hints that the user does not want to see again (in this browser)
const hidden = new Set();

export function isHidden(hint) {
  try { return hidden.has(hint) || localStorage.getItem(`sowa.hide.${hint}`) !== null; } catch { return hidden.has(hint); }
}

export function hide(hint) {
  hidden.add(hint);
  try { localStorage.setItem(`sowa.hide.${hint}`, '1'); } catch { /* until the page is loaded again */ }
}

// gate is the frame of the setup, the sign-in and the "no connection" page
export function gate({ title, text, wide }, ...body) {
  const language = button({ label: languages[lang], icon: 'language', kind: 'ghost', small: true, 'aria-haspopup': 'menu', onClick: () => menu(language, languageItems()) });
  const look = button({ label: t('Appearance'), icon: 'sun', kind: 'ghost', small: true, 'aria-haspopup': 'menu', onClick: () => menu(look, themeItems()) });
  return h('main', { class: 'gate' }, h('div', { class: 'gate-box' + (wide ? ' wide' : '') },
    h('div', { class: 'gate-brand' }, h('img', { class: 'brand-mark', src: '/img/logo.svg', alt: '' }),
      h('div', null, h('h1', null, title), text && h('p', null, text))),
    body,
    h('div', { class: 'gate-foot' }, language, look)));
}
