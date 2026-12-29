// Query log: live view, filters, details and quick rules
import { debounce, h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tn, tServer } from '../lib/i18n.js';
import { attempt, badge, button, card, confirmDialog, copyButton, drawer, empty, menu, searchInput, select, toast } from '../lib/ui.js';
import { explain, hiddenLabel, noResult, protocols, reasonName, ruleLabel, statusBadge } from '../lib/names.js';
import * as fmt from '../lib/format.js';

const PAGE = 100;
const MAX_ROWS = 1000;

const statusOptions = [
  ['', t('All queries')], ['blocked', t('Blocked')], ['filtered', t('Blocked or changed')], ['processed', t('Allowed')], ['allowed', t('Allowed by a rule')],
  ['rewritten', t('Rewritten')], ['safesearch', t('Safe search')], ['error', t('Errors')], ['refused', t('Refused')],
];

// quickRule changes the user's rule for a domain (block, allow or remove) and
// offers to go back to the rule before
export async function quickRule(domain, action, { site = false, undo = true } = {}) {
  const res = await api.post('/filtering/quick', { domain, action, site });
  const names = { domain: fmt.domain(res.domain) };
  const text = { block: t('{domain} is blocked now', names), allow: t('{domain} is allowed now', names), remove: t('Your rule for {domain} was removed', names) }[action];
  toast(text, 'ok', undo && res.before !== action && { label: t('Undo'), onClick: () => quickRule(res.domain, res.before, { undo: false }) });
}

export default async function log(view) {
  const filter = { search: view.params.get('search') || '', status: view.params.get('status') || '', client: view.params.get('client') || '' };
  let rows = [];
  let next = 0;
  let live = true;
  let request = 0;

  const list = h('tbody');
  const table = h('div', { class: 'table-wrap' }, h('table', { class: 'table log-table' },
    h('thead', null, h('tr', null, [t('Time'), t('Domain'), t('Device'), t('Result'), t('Duration')].map((name, i) => h('th', { class: i === 4 ? 'right' : null }, name)), h('th', null, h('span', { class: 'sr-only' }, t('Actions'))))), list));
  const none = h('div', { hidden: true });
  const more = button({ label: t('Show older queries'), kind: 'ghost', wide: true, onClick: older });
  const foot = h('div', { class: 'card-foot', hidden: true }, more);
  const total = h('span', { class: 'muted small num' });
  const clientChip = h('div');

  const params = () => ({ ...filter, limit: PAGE });

  function row(e) {
    const domain = fmt.domain(e.domain);
    const act = e.reason === 'device' || e.status === 'refused' ? null : e.status === 'blocked'
      ? button({ label: t('Allow {domain}', { domain }), icon: 'check', small: true, kind: 'ghost', iconOnly: true, onClick: () => quickRule(e.domain, 'allow') })
      : button({ label: t('Block {domain}', { domain }), icon: 'ban', small: true, kind: 'ghost', iconOnly: true, onClick: () => quickRule(e.domain, 'block') });
    const open = h('button', { type: 'button', class: 'as-link' }, h('b', null, domain));
    const reason = explain(e) || (e.rcode === 'NXDOMAIN' ? t('does not exist') : '');
    const el = h('tr', { class: `clickable${e.status === 'blocked' ? ' is-blocked' : e.status === 'error' || e.status === 'refused' ? ' is-error' : ''}` },
      h('td', { class: 'log-time num nowrap muted', title: fmt.dateTime(e.time) }, fmt.sameDay(e.time, new Date()) ? fmt.timeSeconds(e.time) : `${fmt.day(e.time)}, ${fmt.time(e.time)}`),
      h('td', { class: 'log-main' }, h('div', { class: 'log-domain' }, open, h('span', { class: 'muted small' }, [e.qtype, e.protocol !== 'udp' && protocols[e.protocol], e.cached && t('from the cache')].filter(Boolean).join(' · ')))),
      h('td', { class: 'log-client' }, h('div', { class: 'truncate', style: { 'max-width': '200px' }, title: e.client }, e.client_name || e.client_id || e.client)),
      h('td', { class: 'log-status' }, statusBadge(e.status), reason && h('div', { class: 'muted small truncate hide-s', style: { 'max-width': '230px' }, title: (e.reason === 'upstream' ? tServer(e.rule) : e.rule) || null }, reason)),
      h('td', { class: 'log-ms right num muted nowrap' }, fmt.ms(e.elapsed_ms)),
      h('td', { class: 'log-actions' }, h('div', { class: 'actions row-actions' }, act)));
    el.addEventListener('click', (event) => { if (!event.target.closest('.row-actions')) details(e, setFilter); });
    return el;
  }

  function drawState() {
    none.hidden = rows.length > 0;
    table.hidden = rows.length === 0;
    foot.hidden = !next || rows.length === 0;
    if (rows.length) return;
    const filtered = filter.search || filter.status || filter.client;
    replace(none, filtered
      ? empty('search', t('Nothing found'), t('No query matches these filters.'), button({ label: t('Reset filters'), onClick: () => setFilter({ search: '', status: '', client: '' }) }))
      : empty('list', t('The query log is empty'), t('Queries of your devices appear here immediately.'), h('a', { class: 'btn', href: '#/connect' }, icon('plug'), t('Connect devices'))));
  }

  function setTotal(n) { total.textContent = tn(n, '{n} query stored|{n} queries stored'); }

  async function reload() {
    const mine = ++request;
    table.classList.add('refreshing');
    try {
      const page = await api.get('/querylog', params(), { signal: view.signal });
      if (mine !== request) return;
      rows = page.entries;
      next = page.next || 0;
      replace(list, rows.map(row));
      setTotal(page.total);
      drawState();
    } finally {
      if (mine === request) table.classList.remove('refreshing');
    }
  }

  async function older() {
    const mine = request;
    const page = await api.get('/querylog', { ...params(), older_than: next }, { signal: view.signal });
    if (mine !== request) return;
    rows.push(...page.entries);
    next = page.next || 0;
    list.append(...page.entries.map(row));
    drawState();
  }

  // Live update: only queries that are newer than the first row are added
  async function update() {
    if (!live || document.querySelector('dialog[open]')) return;
    const mine = request;
    const page = await api.get('/querylog', params(), { signal: view.signal });
    if (mine !== request || !live) return;
    setTotal(page.total);
    const newest = rows[0]?.id || 0;
    const fresh = page.entries.filter((e) => e.id > newest);
    if (!fresh.length) return;
    if (fresh.length === page.entries.length && page.next) { // more than a page is new
      rows = page.entries;
      next = page.next;
      replace(list, rows.map(row));
    } else {
      rows = [...fresh, ...rows];
      list.prepend(...fresh.map(row));
      if (rows.length > MAX_ROWS) {
        rows.length = MAX_ROWS;
        while (list.children.length > MAX_ROWS) list.lastChild.remove();
        next = rows.at(-1).id;
      }
    }
    drawState();
  }

  const search = searchInput({ placeholder: t('Domain, device or address'), value: filter.search, onInput: debounce((v) => attempt(() => setFilter({ search: v })), 300) });
  const status = select(statusOptions, filter.status, { 'aria-label': t('Result'), on: { change: (e) => attempt(() => setFilter({ status: e.target.value })) } });
  status.style.width = 'auto';

  function setFilter(change) {
    Object.assign(filter, change);
    if ('search' in change && search.input.value.trim() !== filter.search) search.input.value = filter.search;
    status.value = filter.status;
    replace(clientChip, filter.client && h('button', { type: 'button', class: 'chip', 'aria-pressed': 'true', title: t('Remove filter'), on: { click: () => attempt(() => setFilter({ client: '' })) } }, icon('devices'), filter.client, icon('x')));
    // Keep the address up to date so that the filtered log can be bookmarked
    const query = new URLSearchParams(Object.entries(filter).filter(([, v]) => v)).toString();
    history.replaceState(null, '', '#/log' + (query ? '?' + query : ''));
    return reload();
  }

  const liveButton = button({ label: t('Live'), icon: 'pause', small: true, title: t('Pause the live view'), onClick: () => {
    live = !live;
    replace(liveButton, icon(live ? 'pause' : 'play'), h('span', null, live ? t('Live') : t('Paused')));
    liveButton.title = live ? t('Pause the live view') : t('Continue the live view');
    return live ? update() : null;
  } });
  const actions = button({ label: t('More'), icon: 'more', small: true, iconOnly: true, 'aria-haspopup': 'menu', onClick: () => menu(actions, [
    { label: t('Save as CSV (Excel)'), icon: 'download', onClick: () => save('csv') },
    { label: t('Save as JSON'), icon: 'download', onClick: () => save('json') },
    '-',
    { label: t('Clear the query log'), icon: 'trash', danger: true, onClick: clear },
  ]) });
  const save = (format) => { location.href = api.url('/querylog/export', { ...filter, format }); };

  async function clear() {
    if (!await confirmDialog({ title: t('Clear the query log?'), text: t('All stored queries will be deleted. The statistics are kept.'), action: t('Clear') })) return;
    await api.post('/querylog/clear');
    await reload();
    toast(t('The query log is empty now'), 'ok');
  }

  await setFilter({});
  view.every(3000, update);

  return h('div', null,
    h('div', { class: 'toolbar' }, search, status, clientChip, h('span', { class: 'grow' }), total, liveButton, actions),
    card({ flush: true }, table, none, foot));
}

// details shows everything known about a query
function details(e, setFilter) {
  const line = (name, value) => value && [h('dt', null, name), h('dd', null, value)];
  const blocked = e.status === 'blocked';
  const mine = e.reason === 'custom_block' || e.reason === 'custom_allow';
  const refused = e.status === 'refused';
  const note = e.reason === 'upstream' ? tServer(e.rule)
    : e.reason === 'outside' ? t('The server answers only the home network. You can change this in the settings.')
      : !e.answer?.length && (!e.reason || e.reason === 'domain') && noResult(e.rcode);
  // Where the reason of a refusal is set
  const page = { access: '#/dns/access', outside: '#/dns/access', blocked_host: '#/dns/access', rate_limit: '#/dns/blocking' }[e.reason];
  const act = (action, options) => async () => { await quickRule(e.domain, action, options); el.close(); };
  const el = drawer({
    title: t('Query details'),
    body: h('div', { class: 'stack' },
      h('div', { class: 'stack-s' }, h('div', { class: 'row' }, h('b', { class: 'break grow', style: { 'font-size': '17px' } }, fmt.domain(e.domain)), copyButton(e.domain)),
        h('div', { class: 'row-wrap' }, statusBadge(e.status), e.reason && badge(reasonName(e.reason))),
        note && h('p', { class: 'soft break' }, note)),
      h('div', { class: 'row-wrap' },
        mine && button({ label: t('Remove my rule'), icon: 'trash', small: true, onClick: act('remove') }),
        // A rule does not help a device without internet
        e.reason === 'device' ? h('a', { class: 'btn small', href: '#/clients', on: { click: () => el.close() } }, icon('devices'), t('Devices'))
          : refused ? page && h('a', { class: 'btn small', href: page, on: { click: () => el.close() } }, icon('settings'), t('Settings'))
            : blocked ? button({ label: t('Allow'), icon: 'check', small: true, onClick: act('allow') }) : button({ label: t('Block'), icon: 'ban', small: true, onClick: act('block') }),
        !blocked && !refused && button({ label: t('Block the whole site'), icon: 'ban', small: true, onClick: act('block', { site: true }) }),
        h('a', { class: 'btn small', href: `#/tools/whois?domain=${encodeURIComponent(e.domain)}`, on: { click: () => el.close() } }, icon('search'), t('Who owns it?'))),
      h('dl', { class: 'props' },
        line(t('Time'), fmt.dateTime(e.time)),
        line(t('Technical name'), fmt.domain(e.domain) !== e.domain && h('code', null, e.domain)),
        line(t('Device'), h('span', null, e.client_name && `${e.client_name} · `, h('button', { type: 'button', class: 'as-link accent', on: { click: () => { el.close(); attempt(() => setFilter({ client: e.client_id || e.client })); } } }, e.client_id || e.client))),
        line(t('Record type'), e.qtype),
        line(t('Protocol'), protocols[e.protocol] || e.protocol),
        line(ruleLabel(e), e.rule && e.reason !== 'upstream' && h('code', null, e.rule)),
        line(t('Source'), e.reason && explain(e) !== reasonName(e.reason) && explain(e)),
        line(blocked ? hiddenLabel(e.cname) : t('Forwarded to'), e.cname && h('code', null, e.cname)),
        line(t('Answer'), e.answer?.length > 0 && h('div', { class: 'stack-s' }, e.answer.map((a) => h('code', null, a)))),
        line(t('Response code'), e.rcode),
        line(t('DNS server'), e.cached ? t('from the cache') : e.upstream && h('code', null, e.upstream)),
        line(t('Duration'), fmt.ms(e.elapsed_ms)))),
  });
}
