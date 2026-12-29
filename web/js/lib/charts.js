// Charts drawn as plain SVG: stacked columns over time and ranked bar lists
import { h, replace, svg } from './dom.js';
import * as fmt from './format.js';
import { lang, t } from './i18n.js';

// niceMax rounds up to a value that gives clean axis ticks
function niceMax(value) {
  if (value <= 4) return 4;
  const base = 10 ** Math.floor(Math.log10(value));
  for (const step of [1, 2, 4, 5, 10]) if (value <= step * base) return step * base;
  return 10 * base;
}

// roundedTop is a column with a rounded upper end and a square foot
function roundedTop(x, y, width, height, radius) {
  const r = Math.min(radius, width / 2, height);
  return `M${x} ${y + height}V${y + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${y + height}z`;
}

// timeColumns shows the queries of a period, split into answered and blocked.
// points: [{ t, total, blocked }]; hourly tells hours from days.
export function timeColumns(points, { hourly, height = 230 }) {
  const root = h('div', { class: 'chart' });
  const names = [t('Allowed'), t('Blocked')];
  const label = (p) => (hourly ? `${fmt.time(p.t)} – ${fmt.time(p.t + 3600)}` : fmt.weekday(p.t));
  let shown = 0;
  let tip = null;

  const hide = () => {
    tip?.remove();
    tip = null;
    root.querySelector('.band.active')?.classList.remove('active');
    document.removeEventListener('pointerdown', elsewhere);
  };
  const elsewhere = (event) => { if (!root.contains(event.target)) hide(); };

  const draw = () => {
    const width = Math.max(260, Math.round(root.clientWidth));
    if (width === shown) return;
    shown = width;
    hide();
    const max = niceMax(Math.max(...points.map((p) => p.total), 0));
    const left = Math.max(34, fmt.compact(max).length * 7 + 10);
    const top = 10;
    const bottom = 24;
    const plot = { w: width - left, h: height - top - bottom };
    const slot = plot.w / points.length;
    const bar = Math.max(2, Math.min(24, slot * 0.68));
    const y = (v) => top + plot.h - (v / max) * plot.h;

    const parts = [];
    for (let i = 0; i <= 4; i++) {
      const value = (max / 4) * i;
      const at = Math.round(y(value)) + 0.5;
      parts.push(svg('line', { class: 'grid', x1: left, x2: width, y1: at, y2: at }),
        svg('text', { x: left - 8, y: at + 4, 'text-anchor': 'end' }, fmt.compact(value)));
    }
    // As many time labels as fit side by side
    const every = Math.max(1, Math.ceil((hourly ? 46 : 52) / slot));
    points.forEach((p, i) => {
      const x = left + slot * i + (slot - bar) / 2;
      const allowed = Math.max(0, p.total - p.blocked);
      const base = top + plot.h;
      const gap = allowed && p.blocked ? 2 : 0;
      const ha = (allowed / max) * plot.h;
      const hb = (p.blocked / max) * plot.h;
      if (allowed) parts.push(svg('path', { class: 's1', d: roundedTop(x, base - ha, bar, ha, gap ? 0 : 4) }));
      if (p.blocked && hb > gap) parts.push(svg('path', { class: 's2', d: roundedTop(x, base - ha - hb, bar, Math.max(1, hb - gap), 4) }));
      if ((points.length - 1 - i) % every === 0) {
        const last = i === points.length - 1;
        parts.push(svg('text', { x: last ? Math.min(left + slot * (i + 0.5), width - 16) : left + slot * (i + 0.5), y: height - 6, 'text-anchor': 'middle' },
          hourly ? fmt.time(p.t) : fmt.day(p.t)));
      }
    });
    points.forEach((p, i) => {
      const band = svg('rect', {
        class: 'band', x: left + slot * i, y: top, width: slot, height: plot.h, rx: 4,
        'aria-label': `${label(p)}: ${names[0]} ${fmt.number(p.total - p.blocked)}, ${names[1]} ${fmt.number(p.blocked)}`,
      });
      band.addEventListener('pointerenter', () => show(p, band, left + slot * (i + 0.5), y(p.total), width));
      parts.push(band);
    });
    replace(root, svg('svg', {
      viewBox: `0 0 ${width} ${height}`, height, role: 'img',
      'aria-label': t('Queries over time'),
    }, parts));
  };

  const show = (p, band, x, y, width) => {
    hide();
    band.classList.add('active');
    const share = p.total ? ` · ${fmt.percent(p.blocked, p.total)}` : '';
    tip = h('div', { class: 'chart-tip' }, label(p),
      h('div', null, h('i'), names[0], h('b', null, fmt.number(p.total - p.blocked))),
      h('div', null, h('i', { class: 's2' }), names[1] + share, h('b', null, fmt.number(p.blocked))));
    root.append(tip);
    document.addEventListener('pointerdown', elsewhere);
    const box = tip.getBoundingClientRect();
    tip.style.left = `${Math.max(0, Math.min(x - box.width / 2, width - box.width))}px`;
    tip.style.top = `${Math.max(0, y - box.height - 12)}px`;
  };

  // A finger leaves the chart after every tap: the numbers stay until the next
  // one, but not when the finger moves the page
  root.addEventListener('pointerleave', (event) => { if (event.pointerType !== 'touch') hide(); });
  root.addEventListener('pointercancel', hide);
  // Redraw for the available width; the observer also fires for the first time
  new ResizeObserver(() => { if (root.isConnected && root.clientWidth) draw(); }).observe(root);
  return root;
}

// timeTable is the same data as a table
export function timeTable(points, { hourly }) {
  return h('div', { class: 'table-wrap', style: { 'max-height': '300px', 'overflow-y': 'auto' } }, h('table', { class: 'table num' },
    h('thead', null, h('tr', null, h('th', null, hourly ? t('Hour') : t('Day')),
      [t('Queries'), t('Allowed'), t('Blocked')].map((name) => h('th', { class: 'right' }, name)))),
    h('tbody', null, [...points].reverse().map((p) => h('tr', null,
      h('td', null, hourly ? `${fmt.day(p.t)}, ${fmt.time(p.t)}` : fmt.weekday(p.t)),
      [p.total, p.total - p.blocked, p.blocked].map((v) => h('td', { class: 'right' }, fmt.number(v))))))));
}

export const legend = () => h('div', { class: 'legend' },
  h('span', null, h('i'), t('Allowed')), h('span', null, h('i', { class: 's2' }), t('Blocked')));

// barList ranks items: [{ label, value, note, title, href, onClick, action }]
export function barList(items, { series = 1, format = fmt.number, max } = {}) {
  const top = max ?? Math.max(...items.map((i) => i.value), 1);
  return h('ul', { class: 'bars' }, items.map((item) => {
    const width = Math.max(1.5, (item.value / top) * 100);
    const name = item.onClick
      ? h('button', { type: 'button', class: 'as-link truncate', title: item.title || item.label, on: { click: item.onClick } }, item.label)
      : item.href
        ? h('a', { class: 'truncate', href: item.href, title: item.title || item.label }, item.label)
        : h('span', { class: 'truncate', title: item.title || item.label }, item.label);
    return h('li', null,
      h('div', { class: 'row' }, item.icon, name),
      h('div', { class: 'value' }, format(item.value), item.note && h('small', null, item.note)),
      h('div', { class: 'bar', 'aria-hidden': 'true' }, h('i', { class: series === 2 ? 's2' : null, style: { width: `${width}%` } })));
  }));
}

export const locale = lang;
