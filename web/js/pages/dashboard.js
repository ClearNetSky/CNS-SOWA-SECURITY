// Dashboard: state of the protection and statistics
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tn } from '../lib/i18n.js';
import { button, card, empty, menu, notice, segmented, toast } from '../lib/ui.js';
import { barList, legend, timeColumns, timeTable } from '../lib/charts.js';
import { refreshStatus, setProtection, state, subscribe } from '../lib/state.js';
import { hide, isHidden } from '../lib/prefs.js';
import { pauseItems } from '../lib/protection.js';
import { reasonName } from '../lib/names.js';
import * as fmt from '../lib/format.js';

const periods = [['24h', t('24 hours'), 1], ['7d', t('7 days'), 7], ['30d', t('30 days'), 30], ['90d', t('90 days'), 90]];

function savedPeriod() {
  try { return sessionStorage.getItem('sowa.period') || '24h'; } catch { return '24h'; }
}

export default async function dashboard(view) {
  let period = savedPeriod();
  let asTable = false;
  let last = '';
  let stats = await api.get('/stats', { period }, { signal: view.signal });

  const hero = h('div');
  const hint = h('div');
  const body = h('div', { class: 'stack' });
  const filter = h('div');

  const drawFilter = () => {
    const usable = periods.filter(([, , days]) => days === 1 || days <= stats.retention_days);
    replace(filter, usable.length > 1 && segmented(usable, period, choose, t('Period')));
  };

  async function choose(value) {
    period = value;
    try { sessionStorage.setItem('sowa.period', value); } catch { /* not remembered */ }
    body.classList.add('refreshing');
    await refresh(true).finally(() => body.classList.remove('refreshing'));
  }

  async function refresh(force) {
    const wanted = period;
    const next = await api.get('/stats', { period: wanted }, { signal: view.signal });
    if (wanted !== period) return; // another period was chosen meanwhile
    stats = next;
    const key = JSON.stringify(next);
    // Unchanged numbers and a chart that is being read stay as they are
    if (!force && (key === last || body.querySelector('.chart:hover'))) return;
    last = key;
    drawBody();
  }

  function drawBody() {
    drawFilter();
    replace(body, stats.total || stats.series.some((p) => p.total) ? overview() : nothing());
  }

  const nothing = () => h('div', { class: 'card' }, stats.enabled
    ? empty('activity', t('No queries yet'), t('As soon as a device uses this DNS server, you will see here what it asks for and what was blocked.'),
      h('a', { class: 'btn primary', href: '#/connect' }, icon('plug'), t('Connect devices')))
    : empty('activity', t('Statistics are turned off'), t('Turn them on in the settings to see what happens in your network.'),
      h('a', { class: 'btn', href: '#/settings' }, icon('settings'), t('Open settings'))));

  function overview() {
    const hourly = stats.period === '24h';
    const chart = h('div');
    const drawChart = () => replace(chart, asTable ? timeTable(stats.series, { hourly }) : timeColumns(stats.series, { hourly }));
    const view2 = segmented([['chart', t('Chart')], ['table', t('Table')]], asTable ? 'table' : 'chart', (v) => { asTable = v === 'table'; drawChart(); }, t('View'));
    drawChart();

    const log = (params) => '#/log?' + new URLSearchParams(params);
    const kv = (list, make) => list.map((e) => ({ label: e.label || fmt.domain(e.name), value: e.count, note: fmt.percent(e.count, stats.total), ...make(e) }));
    const panel = (title, text, items, options, none) => card({ title, text }, items.length ? barList(items, options) : h('p', { class: 'muted' }, none));

    return [
      h('div', { class: 'kpis' },
        kpi('activity', t('Queries'), fmt.compact(stats.total), change(stats.total, stats.previous?.total)),
        kpi('ban', t('Blocked'), fmt.compact(stats.blocked), t('{share} of all queries', { share: fmt.percent(stats.blocked, stats.total) })),
        kpi('shield-alert', t('Dangerous sites'), fmt.compact(stats.safebrowsing), stats.safebrowsing ? t('Malware, phishing and scam') : t('No threats found')),
        kpi('zap', t('Response time'), fmt.ms(stats.avg_time_ms), t('{share} from the cache', { share: fmt.percent(stats.cached, stats.total) }))),
      card({ title: t('Queries over time'), actions: view2 }, h('div', { class: 'stack' }, legend(), chart)),
      h('div', { class: 'grid-2' },
        panel(t('Most blocked domains'), null, kv(stats.top_blocked, (e) => ({ note: '', href: log({ search: e.name, status: 'blocked' }) })), { series: 2 }, t('Nothing has been blocked in this period.')),
        panel(t('Most requested domains'), null, kv(stats.top_domains, (e) => ({ note: '', href: log({ search: e.name }) })), {}, t('No queries in this period.')),
        panel(t('Most active devices'), null, kv(stats.top_clients, (e) => ({ title: e.name, href: log({ client: e.name }) })), {}, t('No queries in this period.')),
        panel(t('Why it was blocked'), null, stats.reasons.map((e) => ({ label: reasonName(e.name), value: e.count, note: fmt.percent(e.count, stats.blocked) })), { series: 2 }, t('Nothing has been blocked in this period.')),
        stats.top_services.length > 0 && panel(t('Blocked services'), null, stats.top_services.map((e) => ({ label: e.label || e.name, value: e.count })), { series: 2 }),
        stats.upstreams.length > 0 && panel(t('DNS servers used'), t('Number of queries and average response time'),
          stats.upstreams.map((u) => ({ label: u.address, value: u.count, note: fmt.ms(u.avg_ms) })), {}))];
  }

  view.onLeave(subscribe(({ status }) => { drawHero(hero, status); drawHint(hint, status); }));
  last = JSON.stringify(stats);
  drawBody();
  view.every(10000, () => refresh(false));

  return h('div', { class: 'stack' }, hero, hint, filter, body);
}

const kpi = (name, label, value, sub) => h('div', { class: 'card kpi' },
  h('span', { class: 'name' }, icon(name), label), h('span', { class: 'value' }, value), h('span', { class: 'sub' }, sub));

// change compares with the preceding period of the same length
function change(now, before) {
  if (!before) return t('in this period');
  const share = (now - before) / before;
  if (Math.abs(share) < 0.01) return t('as many as in the period before');
  return share > 0 ? t('{share} more than before', { share: fmt.percent(share, 1) }) : t('{share} fewer than before', { share: fmt.percent(-share, 1) });
}

function drawHero(host, status) {
  if (!status) return;
  const { protection: p, filtering: f } = status;
  const key = JSON.stringify([p, f, Math.floor(Date.now() / 60000)]);
  if (host.dataset.key === key) return;
  host.dataset.key = key;

  const rules = f.updating && !f.total_rules ? t('Filter lists are being downloaded…')
    : [fmt.rules(f.total_rules), tn(f.active_lists, 'from {n} list|from {n} lists')].join(' ') + (f.last_refresh ? ` · ${t('checked {ago}', { ago: fmt.ago(f.last_refresh) })}` : '');
  const resume = button({ label: p.enabled ? t('Resume now') : t('Turn protection on'), icon: 'play', kind: 'primary', onClick: () => setProtection({ enabled: true }) });
  const pause = button({ label: t('Pause'), icon: 'pause', 'aria-haspopup': 'menu', onClick: () => menu(pause, pauseItems()) });
  const look = !p.enabled ? ['is-off', 'shield-off', t('Protection is off'), t('Ads, trackers and dangerous sites are not blocked.')]
    : p.paused_until ? ['is-paused', 'pause', t('Protection is paused'), t('It starts again at {time}.', { time: fmt.time(p.paused_until) })]
      : ['', 'shield-check', t('Your network is protected'), rules];
  replace(host, h('section', { class: `card hero ${look[0]}` },
    h('div', { class: 'hero-mark' }, icon(look[1])), h('div', null, h('h2', null, look[2]), h('p', null, look[3])),
    h('div', { class: 'actions' }, p.active ? pause : resume)));
}

// adList offers the recommended list while the big ad servers are not blocked
const adList = (list, hideIt) => h('div', { class: 'row' },
  button({ label: list.id ? t('Turn on') : t('Add list'), small: true, onClick: async () => {
    if (list.id) await api.put(`/filtering/lists/${list.id}`, { enabled: true });
    const res = !list.id && await api.post('/filtering/lists', { kind: 'block', name: list.name, url: list.url });
    toast(res ? t('Added: {rules}', { rules: fmt.rules(res.rules) }) : t('Saved'), 'ok');
    await refreshStatus();
  } }),
  hideIt);

// Hints about the most common reasons why nothing is blocked
function drawHint(host, status) {
  if (!status || state.offline) return;
  const you = status.you || {};
  const unused = you.last_query !== undefined && (!you.last_query || Date.now() / 1000 - you.last_query > 86400);
  const { filtering: f } = status;
  const list = !isHidden('ads') && f.suggest;
  const items = [
    f.lists_failed > 0 && ['warn', tn(f.lists_failed, '{n} filter list could not be downloaded.|{n} filter lists could not be downloaded.'), '#/filters', t('Show')],
    list && ['warn', t('Most ads still get through: the big ad servers are not in the lists that are turned on. They are in the free list “{list}”, which is updated every day.', { list: list.name }), list, null, 'ads'],
    status.fragile && !isHidden('window') && ['', t('S.O.W.A Security runs in a window. When the window is closed or the computer restarts, your devices have no internet. As a service the program always runs.'), '#/settings/system', t('Show how'), 'window'],
    unused && !status.dns.error && ['', t('This device does not use S.O.W.A Security yet.'), '#/connect', t('Connect devices')],
    status.update && ['', t('Version {v} is available.', { v: status.update }), '#/settings/system', t('Show')],
  ].filter(Boolean);
  const key = JSON.stringify(items);
  if (host.dataset.key === key) return;
  host.dataset.key = key;
  host.className = items.length ? 'stack-s' : '';
  host.hidden = !items.length;
  replace(host, items.map(([kind, text, target, action, name]) => {
    const hideIt = name && button({ label: t('Hide'), small: true, kind: 'ghost', onClick: () => { hide(name); drawHint(host, status); } });
    const link = action && h('a', { class: 'btn small', href: target }, action);
    return notice(h('div', { class: 'row-wrap between' }, h('span', { class: 'grow' }, text),
      !action ? adList(target, hideIt) : hideIt ? h('div', { class: 'row' }, link, hideIt) : link), kind);
  }));
}
