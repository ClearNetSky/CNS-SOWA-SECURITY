// Entry point: decides between setup, sign-in and the application, draws the
// frame (navigation, top bar, banners) and routes between the pages.
import { h, replace } from './lib/dom.js';
import { icon } from './lib/icons.js';
import { api, onSession } from './lib/api.js';
import { t, tServer } from './lib/i18n.js';
import { button, confirmDialog, empty, loading, menu } from './lib/ui.js';
import { gate, languageItems, themeItems } from './lib/prefs.js';
import { pauseItems } from './lib/protection.js';
import { refreshStatus, setProtection, startPolling, state, stopPolling, subscribe } from './lib/state.js';
import * as fmt from './lib/format.js';

const app = document.getElementById('app');

const pages = {
  dashboard: { name: t('Dashboard'), icon: 'dashboard', load: () => import('./pages/dashboard.js') },
  log: { name: t('Query log'), short: t('Log'), icon: 'list', load: () => import('./pages/log.js') },
  filters: { name: t('Filters'), icon: 'filter', load: () => import('./pages/filters.js') },
  services: { name: t('Services'), icon: 'apps', load: () => import('./pages/services.js') },
  family: { name: t('Family'), icon: 'heart', load: () => import('./pages/family.js') },
  rewrites: { name: t('DNS rewrites'), icon: 'swap', load: () => import('./pages/rewrites.js') },
  clients: { name: t('Devices'), icon: 'devices', load: () => import('./pages/clients.js') },
  connect: { name: t('Connect devices'), icon: 'plug', load: () => import('./pages/connect.js') },
  dns: { name: t('DNS server'), icon: 'server', load: () => import('./pages/dns.js') },
  dhcp: { name: t('DHCP server'), icon: 'network', load: () => import('./pages/dhcp.js') },
  tools: { name: t('Tools'), icon: 'wrench', load: () => import('./pages/tools.js') },
  settings: { name: t('Settings'), icon: 'settings', load: () => import('./pages/settings.js') },
};

const groups = [
  [t('Overview'), ['dashboard', 'log']],
  [t('Protection'), ['filters', 'services', 'family', 'rewrites']],
  [t('Network'), ['clients', 'connect', 'dns', 'dhcp']],
  [t('System'), ['tools', 'settings']],
];

// ------------------------------------------------------------------- Session

let booting = null;

// boot shows what fits the state of the server. Several requests may find out
// at the same time that the session has ended, so it runs only once.
function boot() {
  booting ??= decide().finally(() => { booting = null; });
  return booting;
}

async function decide() {
  leave();
  stopPolling();
  document.querySelectorAll('dialog').forEach((d) => d.close());
  let status;
  try {
    status = await api.get('/auth/status');
  } catch (err) {
    replace(app, gate({ title: t('No connection'), text: err.message },
      button({ label: t('Try again'), icon: 'refresh', kind: 'primary', wide: true, onClick: boot })));
    return;
  }
  if (!status.configured) {
    const { default: setup } = await import('./pages/setup.js');
    setup(app, boot);
  } else if (!status.authenticated) {
    const { default: login } = await import('./pages/login.js');
    login(app, boot);
  } else {
    await start(status);
  }
}

onSession({ unauthorized: boot, setup: boot });

// --------------------------------------------------------------------- Frame

let title = null;
let content = null;
let shown = null; // name of the page on screen

async function start(session) {
  shown = null;
  title = h('h1');
  content = h('main', { class: 'content', id: 'content', tabindex: '-1' });

  const link = (name) => h('a', { class: 'nav-link', href: `#/${name}`, data: { page: name } }, icon(pages[name].icon), pages[name].name);
  const sidebar = h('aside', { class: 'sidebar', id: 'sidebar' },
    h('a', { class: 'brand', href: '#/dashboard' }, h('img', { class: 'brand-mark', src: '/img/logo.svg', alt: '' }),
      h('span', null, h('b', null, 'S.O.W.A Security'), h('small', null, 'Clear Net Sky'))),
    h('nav', { 'aria-label': t('Main menu') }, groups.map(([name, list]) => h('div', { class: 'nav-group' }, h('span', null, name), list.map(link)))),
    h('div', { class: 'sidebar-foot' }, t('Version {v}', { v: session.version })));

  const scrim = h('button', { type: 'button', class: 'scrim', hidden: true, 'aria-label': t('Close') });
  const openers = [];
  const toggleSidebar = (open) => {
    sidebar.classList.toggle('is-open', open);
    scrim.hidden = !open;
    for (const o of openers) o.setAttribute('aria-expanded', String(open));
    if (open) sidebar.querySelector('.nav-link')?.focus();
  };
  scrim.addEventListener('click', () => toggleSidebar(false));
  sidebar.addEventListener('click', (event) => { if (event.target.closest('a')) toggleSidebar(false); });
  sidebar.addEventListener('keydown', (event) => { if (event.key === 'Escape') toggleSidebar(false); });

  const menuButton = button({ label: t('Main menu'), icon: 'menu', kind: 'ghost', iconOnly: true, 'aria-controls': 'sidebar', onClick: () => toggleSidebar(true) });
  menuButton.classList.add('menu-button');
  const more = h('button', { type: 'button', 'aria-controls': 'sidebar', on: { click: () => toggleSidebar(true) } }, icon('menu'), h('span', null, t('More')));
  openers.push(menuButton, more);

  const guard = h('button', { type: 'button', class: 'btn small guard', 'aria-haspopup': 'menu', on: { click: () => protectionMenu(guard) } });
  const account = button({ label: t('Account and appearance'), icon: 'user', kind: 'ghost', iconOnly: true, 'aria-haspopup': 'menu', onClick: () => accountMenu(account, session.username) });
  const banners = h('div', { role: 'status' });

  replace(app,
    h('a', { class: 'skip', href: '#content', on: { click: (event) => { event.preventDefault(); content.focus(); } } }, t('Skip to content')),
    h('div', { class: 'shell' }, sidebar, scrim,
      h('div', { class: 'main' }, h('header', { class: 'topbar' }, menuButton, title, guard, account), banners, content),
      h('nav', { class: 'tabbar', 'aria-label': t('Main menu') },
        ['dashboard', 'log', 'filters', 'clients'].map((name) => h('a', { href: `#/${name}`, data: { page: name } }, icon(pages[name].icon), h('span', null, pages[name].short || pages[name].name))), more)));

  try { await refreshStatus(); } catch { /* polling goes on and also notices the end of the session */ }
  subscribe(({ status, offline }) => {
    // After an update of the program the old page may not fit it any more
    if (!offline && status.version !== session.version && !view?.unsaved?.() && !document.querySelector('dialog[open]')) location.reload();
    drawGuard(guard, status, offline);
    drawBanners(banners, status, offline);
  });
  startPolling();
  await show();
}

function drawGuard(el, status, offline) {
  const p = status?.protection;
  let look = ['ok', 'shield-check', t('Protected')];
  if (offline) look = ['bad', 'error', t('No connection')];
  else if (!p?.enabled) look = ['bad', 'shield-off', t('Protection is off')];
  else if (p.paused_until) look = ['warn', 'pause', t('Paused until {time}', { time: fmt.time(p.paused_until) })];
  const key = look.join();
  if (el.dataset.look === key) return;
  el.dataset.look = key;
  el.className = `btn small guard ${look[0]}`;
  replace(el, icon(look[1]), h('span', null, look[2]));
}

function protectionMenu(anchor) {
  const p = state.status?.protection;
  if (!p) return;
  const resume = { label: p.enabled ? t('Resume protection') : t('Turn protection on'), icon: 'shield-check', onClick: () => setProtection({ enabled: true }) };
  menu(anchor, [
    !p.active && resume,
    ...(p.enabled ? [t('Pause protection'), ...pauseItems()] : []),
    p.enabled && '-',
    p.enabled && { label: t('Turn protection off'), icon: 'power', danger: true, onClick: () => setProtection({ enabled: false }) },
  ]);
}

function accountMenu(anchor, name) {
  menu(anchor, [
    t('Signed in as {name}', { name }),
    { label: t('Account and sessions'), icon: 'lock', onClick: () => { location.hash = '#/settings/account'; } },
    '-', t('Appearance'), ...themeItems(),
    '-', t('Language'), ...languageItems(),
    '-', { label: t('Sign out'), icon: 'logout', onClick: async () => { await api.post('/auth/logout'); await boot(); } },
  ]);
}

let bannerKey = '';

function drawBanners(host, status, offline) {
  const list = [];
  if (offline) {
    list.push(['bad', 'error', t('No connection to S.O.W.A Security. Trying again…')]);
  } else if (status) {
    if (status.dns.error) list.push(['bad', 'error', t('The DNS server is not working: {error}', { error: tServer(status.dns.error) }), 'dns']);
    for (const w of status.dns.warnings || []) list.push(['', 'warning', tServer(w), 'dns']);
    if (status.dhcp?.enabled && status.dhcp.error) list.push(['bad', 'error', t('The DHCP server is not working: {error}', { error: tServer(status.dhcp.error) }), 'dhcp']);
    if (!status.protection.enabled) list.push(['bad', 'shield-off', t('Protection is off: ads, trackers and dangerous sites are not blocked.'), 'on']);
  }
  const key = JSON.stringify(list);
  if (key === bannerKey && host.childNodes.length === list.length) return;
  bannerKey = key;
  replace(host, list.map(([kind, name, text, action]) => h('div', { class: 'banner' + (kind ? ' is-bad' : '') }, icon(name), h('p', null, text),
    action === 'on' && button({ label: t('Turn on'), small: true, onClick: () => setProtection({ enabled: true }) }),
    pages[action] && h('a', { class: 'btn small', href: `#/${action}` }, t('Open settings')))));
}

// -------------------------------------------------------------------- Router

let view = null; // the page on screen
let hash = '';

function leave() {
  view?.controller.abort();
  view = null;
}

// createView is what a page gets to work with: its address, a signal that ends
// with the page, periodic updates and a guard for unsaved changes.
function createView(path, params) {
  const controller = new AbortController();
  return {
    controller, path, params, signal: controller.signal,
    unsaved: null, // function: are there unsaved changes?
    reload: show, // draws the page again with the values of the server
    onLeave: (fn) => controller.signal.addEventListener('abort', fn),
    every(ms, fn) {
      let timer = null;
      const tick = async () => {
        if (!document.hidden) { try { await fn(); } catch { /* the next attempt may work */ } }
        if (!controller.signal.aborted) timer = setTimeout(tick, ms);
      };
      timer = setTimeout(tick, ms);
      controller.signal.addEventListener('abort', () => clearTimeout(timer));
    },
  };
}

async function show() {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [first, ...rest] = path.split('/').filter(Boolean);
  const name = Object.hasOwn(pages, first || '') ? first : 'dashboard';
  const page = pages[name];

  leave();
  hash = location.hash;
  const mine = view = createView(rest, new URLSearchParams(query));
  title.textContent = page.name;
  document.title = `${page.name} — S.O.W.A Security`;
  for (const a of app.querySelectorAll('[data-page]')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  // Fast pages replace the previous one directly, without a flash
  const timer = setTimeout(() => replace(content, loading()), shown === name ? 500 : 120);
  try {
    const module = await page.load();
    const result = mine === view ? await module.default(mine) : null;
    if (mine !== view) return;
    replace(content, result);
    if (shown !== name) scrollTo(0, 0);
    shown = name;
  } catch (err) {
    if (mine !== view || err?.name === 'AbortError' || err?.code === 'unauthorized') return;
    if (!err?.status && err?.code !== 'offline') console.error(err);
    shown = null;
    replace(content, h('div', { class: 'card' }, empty('warning', t('This page cannot be shown'), err?.message || String(err),
      button({ label: t('Try again'), icon: 'refresh', onClick: show }))));
  } finally {
    clearTimeout(timer);
  }
}

let asking = false;

window.addEventListener('hashchange', async () => {
  if (!title?.isConnected || asking) return;
  if (view?.unsaved?.()) {
    const target = location.hash;
    history.replaceState(null, '', hash || '#/dashboard');
    asking = true;
    const agreed = await confirmDialog({ title: t('Leave without saving?'), text: t('Your changes on this page will be lost.'), action: t('Leave') });
    asking = false;
    if (!agreed) return;
    history.pushState(null, '', target);
  }
  show();
});

window.addEventListener('beforeunload', (event) => { if (view?.unsaved?.()) event.preventDefault(); });

// "/" moves to the search field of the page
document.addEventListener('keydown', (event) => {
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.target.closest('input, textarea, select, [contenteditable]') || document.querySelector('dialog[open]')) return;
  const search = content?.querySelector('[data-search]');
  if (search) { event.preventDefault(); search.focus(); search.select(); }
});

boot();
