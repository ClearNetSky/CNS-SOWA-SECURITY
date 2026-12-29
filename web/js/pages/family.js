// Family: categories, internet schedule and safe search
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { lang, t } from '../lib/i18n.js';
import { button, card, input, notice, setting, toast, toggle } from '../lib/ui.js';
import { categories } from '../lib/names.js';
import * as fmt from '../lib/format.js';

const engines = [
  ['google', 'Google'], ['youtube', t('YouTube (restricted mode)')], ['bing', 'Bing'], ['yandex', 'Yandex'],
  ['duckduckgo', 'DuckDuckGo'], ['ecosia', 'Ecosia'], ['brave', 'Brave'], ['pixabay', 'Pixabay'],
];

// Monday … Sunday in the language of the interface (2024-01-01 was a Monday)
const weekday = new Intl.DateTimeFormat(lang, { weekday: 'short' });
const days = [1, 2, 3, 4, 5, 6, 7].map((d) => weekday.format(new Date(2024, 0, d)));

const minutes = (time) => { const [a, b] = time.split(':').map(Number); return a * 60 + b; };

export default async function family(view) {
  const [parental, search] = await Promise.all([
    api.get('/parental', null, { signal: view.signal }), api.get('/safesearch', null, { signal: view.signal })]);
  let settings = parental.settings;
  const details = h('div', { class: 'stack-l' });

  const put = async (change) => { settings = await api.put('/parental', change); };

  const off = notice(t('Family protection is turned off. The choices below apply as soon as you turn it on.'));
  const drawMaster = () => { details.classList.toggle('is-disabled', !settings.enabled); off.hidden = settings.enabled; };
  const master = toggle({ checked: settings.enabled, label: t('Family protection'), onChange: async (enabled) => { await put({ enabled }); drawMaster(); } });

  // Categories
  const known = Object.entries(categories).filter(([id]) => parental.categories.some((c) => c.id === id));
  const category = ([id, [name, text, image, key]]) => {
    const el = h('label', { class: 'cat' + (settings[key] ? ' is-on' : '') }, icon(image), h('div', { class: 'grow' }, h('div', { class: 'strong' }, name), h('p', null, text)),
      toggle({ checked: settings[key], label: name, onChange: async (value) => { await put({ [key]: value }); el.classList.toggle('is-on', value); } }));
    el.dataset.category = id;
    return el;
  };

  replace(details, off,
    card({ title: t('What is blocked'), text: t('Every category combines maintained lists with well-known sites and apps') }, h('div', { class: 'cats' }, known.map(category))),
    schedule(view, () => settings, put, parental.clock));
  drawMaster();

  return h('div', { class: 'stack-l' },
    card({}, setting(t('Family protection'), t('Applies to all devices. For a single device open “Devices”, for example to protect only the phone of a child.'), master)),
    details,
    safeSearch(search));
}

// ---------------------------------------------------------- Internet schedule

// The schedule follows the clock of the server, which may be wrong or set to
// another time zone
const clockNotice = (clock) => Math.abs(new Date(clock) - Date.now()) > 3 * 60000
  && notice(t('The schedule follows the clock of the computer with S.O.W.A Security, which shows {time} now. If that is wrong, correct the time or the time zone there.', { time: fmt.dateTime(clock) }), 'warn');

function schedule(view, current, put, clock) {
  let draft = current().schedule.map((d) => ({ ...d }));
  let changed = false;
  const save = button({ label: t('Save'), kind: 'primary', disabled: true, onClick: async () => {
    if (draft.some((d) => d.enabled && (!d.from || !d.to))) { toast(t('Enter a start and an end for every limited day'), 'bad'); return; }
    await put({ schedule: draft });
    touch(); // something may have been changed meanwhile
    toast(t('Schedule saved'), 'ok');
  } });
  view.unsaved = () => changed;
  const touch = () => { changed = JSON.stringify(draft) !== JSON.stringify(current().schedule); save.disabled = !changed; };

  const week = h('div', { class: 'week' });
  const bars = days.map(() => h('div', { class: 'day-bar', 'aria-hidden': 'true' }));
  // The green hours. A window that ends after midnight, for example Saturday
  // 08:00 – 01:00, goes on at the beginning of the next day.
  const drawBars = () => {
    const windows = draft.map((d) => ({ limited: d.enabled, from: minutes(d.from || '0:0'), to: minutes(d.to || '0:0') }));
    windows.forEach(({ limited, from, to }, i) => {
      const before = windows.at(i - 1);
      const parts = !limited || from === to ? [[0, 1440]]
        : [[from, from < to ? to : 1440], before.limited && before.to < before.from && [0, Math.min(before.to, from)]];
      replace(bars[i], parts.filter(Boolean).map(([a, b]) => h('i', { style: { left: `${a / 14.4}%`, width: `${(b - a) / 14.4}%` } })));
    });
  };
  const drawWeek = () => {
    replace(week, draft.map(day), h('div', { class: 'day-scale', 'aria-hidden': 'true' }, ['0:00', '6:00', '12:00', '18:00', '24:00'].map((v) => h('span', null, v))));
    drawBars();
  };

  function day(d, i) {
    const time = (key, label) => input({ type: 'time', value: d[key], 'aria-label': `${days[i]}: ${label}`, on: { input: (e) => { d[key] = e.target.value; touch(); drawBars(); } } });
    const el = h('div', { class: 'day' + (d.enabled ? '' : ' is-free') },
      h('b', null, days[i]),
      h('label', { class: 'row' }, toggle({ checked: d.enabled, label: t('Limit {day}', { day: days[i] }), onChange: (v) => { d.enabled = v; el.classList.toggle('is-free', !v); state.textContent = v ? t('limited') : t('all day'); touch(); drawBars(); } })),
      bars[i], h('div', { class: 'times' }, time('from', t('from')), '–', time('to', t('to'))));
    const state = h('span', { class: 'small muted hide-s' }, d.enabled ? t('limited') : t('all day'));
    el.querySelector('label').append(state);
    return el;
  }

  drawWeek();
  const copy = button({ label: t('Monday’s times for all days'), icon: 'copy', small: true, kind: 'ghost', onClick: () => { draft = draft.map(() => ({ ...draft[0] })); touch(); drawWeek(); } });
  const el = card({
    title: t('Internet schedule'), text: t('Internet access is only possible during the green hours'),
    actions: toggle({ checked: current().schedule_enabled, label: t('Internet schedule'), onChange: async (v) => { await put({ schedule_enabled: v }); open(v); } }),
    foot: [copy, h('span', { class: 'grow' }), save],
  }, h('div', { class: 'stack' }, clockNotice(clock), week));
  const open = (on) => { el.querySelector('.card-body').hidden = el.querySelector('.card-foot').hidden = !on; };
  open(current().schedule_enabled);
  return el;
}

// --------------------------------------------------------------- Safe search

function safeSearch(first) {
  let settings = first;
  const list = h('div', { class: 'checks' });
  const put = async (change) => { settings = await api.put('/safesearch', change); };
  const draw = () => replace(list, engines.map(([id, name]) => h('label', { class: 'row' },
    toggle({ checked: settings[id], disabled: !settings.enabled, label: name, onChange: (v) => put({ [id]: v }) }), name)));
  draw();
  return card({
    title: t('Safe search'), text: t('Search engines hide explicit results. This setting also works without family protection.'),
    actions: toggle({ checked: settings.enabled, label: t('Safe search'), onChange: async (enabled) => { await put({ enabled }); draw(); } }),
  }, list);
}
