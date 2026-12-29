// Services: block popular apps and sites with one switch
import { h, replace } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { t, tn } from '../lib/i18n.js';
import { confirmDialog, button, empty, searchInput, toast, toggle } from '../lib/ui.js';
import { serviceGroups, serviceIcon } from '../lib/names.js';

// servicePicker shows all services with switches. save(ids, block, all) is
// called for every change: the services that change, whether they are blocked
// now and the complete list. It may reject.
export function servicePicker({ groups, services, blocked }, save, extra) {
  const on = new Set(blocked);
  let group = '';
  let query = '';
  const host = h('div', { class: 'stack' });
  const chips = h('div', { class: 'chips', role: 'group', 'aria-label': t('Category') });
  const count = h('span', { class: 'muted small num' });

  // apply switches services and takes the change back if saving fails
  async function apply(ids, value, send = save) {
    const changed = ids.filter((id) => on.has(id) !== value);
    const set = (v) => { for (const id of changed) if (v) on.add(id); else on.delete(id); drawCount(); };
    set(value);
    try {
      await send(changed, value, [...on]);
    } catch (err) {
      set(!value);
      throw err;
    }
  }
  const action = extra?.({ apply, draw: () => draw(), on });

  const drawCount = () => {
    count.textContent = on.size ? tn(on.size, '{n} service blocked|{n} services blocked') : t('Nothing is blocked');
    if (action) action.hidden = !on.size;
  };

  const tile = (s) => {
    const el = h('label', { class: 'tile' + (on.has(s.id) ? ' is-on' : '') }, serviceIcon(s.icon), h('span', { class: 'truncate' }, s.name),
      toggle({ checked: on.has(s.id), label: t('Block {name}', { name: s.name }), onChange: async (value) => {
        el.classList.toggle('is-on', value);
        try { await apply([s.id], value); } catch (err) { el.classList.toggle('is-on', !value); throw err; }
      } }));
    return el;
  };

  const draw = () => {
    replace(chips, [['', t('All')], ...groups.map((id) => [id, serviceGroups[id] || id])].map(([id, name]) =>
      h('button', { type: 'button', class: 'chip', 'aria-pressed': String(id === group), on: { click: () => { group = id; draw(); } } }, name)));
    const sections = groups.filter((id) => !group || id === group).map((id) => {
      const members = services.filter((s) => s.group === id);
      const found = members.filter((s) => !query || s.name.toLowerCase().includes(query) || s.id.includes(query));
      if (!found.length) return null;
      const all = members.every((s) => on.has(s.id));
      return h('section', null,
        h('div', { class: 'row between section-head' }, h('h2', null, serviceGroups[id] || id),
          button({ label: all ? t('Allow all') : t('Block all'), small: true, kind: 'ghost', onClick: async () => { await apply(members.map((s) => s.id), !all); draw(); } })),
        h('div', { class: 'tiles' }, found.map(tile)));
    }).filter(Boolean);
    replace(host, sections.length ? sections : h('div', { class: 'card' }, empty('search', t('Nothing found'), t('You can block any other site under “Filters” → “My rules”.'))));
  };

  drawCount();
  draw();
  return h('div', { class: 'stack' },
    h('div', { class: 'toolbar', style: { 'margin-bottom': '0' } }, searchInput({ placeholder: t('Search services'), onInput: (v) => { query = v.toLowerCase(); draw(); } }), count, action),
    chips, host);
}

export default async function services(view) {
  const data = await api.get('/services', null, { signal: view.signal });
  // Only the changes are sent: another device may have changed other services
  return servicePicker(data, (ids, block) => api.put('/services', { [block ? 'block' : 'allow']: ids }), ({ apply, draw, on }) =>
    button({ label: t('Allow everything'), onClick: async () => {
      if (!await confirmDialog({ title: t('Allow all services?'), text: t('Services that are blocked now will be available again on all devices.'), action: t('Allow everything'), danger: false })) return;
      await apply([...on], false, () => api.put('/services', { blocked: [] }));
      draw();
      toast(t('All services are allowed'), 'ok');
    } }));
}
