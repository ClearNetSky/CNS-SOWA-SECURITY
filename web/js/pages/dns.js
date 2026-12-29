// DNS server: upstream servers, blocking and cache, encryption, access
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tn, tServer } from '../lib/i18n.js';
import { badge, busy, button, card, confirmDialog, field, input, menu, notice, select, setting, showFormError, tabs, tagsInput, toast, toggle } from '../lib/ui.js';
import { refreshStatus } from '../lib/state.js';
import * as fmt from '../lib/format.js';

const pages = { servers, blocking, encryption, access };

export default async function dns(view) {
  const tab = Object.hasOwn(pages, view.path[0] || '') ? view.path[0] : 'servers';
  return h('div', null,
    tabs([['#/dns', t('Servers')], ['#/dns/blocking', t('Blocking and cache')], ['#/dns/encryption', t('Encryption')], ['#/dns/access', t('Access')]], tab === 'servers' ? '#/dns' : `#/dns/${tab}`),
    await pages[tab](view));
}

// form ties fields to a bar with a save button that appears after the first
// change: collect() returns the changed settings
function form(view, fields, collect, { path = '/dns', done, fallback } = {}) {
  const save = button({ label: t('Save'), kind: 'primary', type: 'submit' });
  const discard = button({ label: t('Discard'), onClick: () => { bar.hidden = true; view.reload(); } });
  const bar = h('div', { class: 'save-bar', role: 'status', hidden: true }, h('span', { class: 'grow' }, t('There are unsaved changes')), discard, save);
  const el = h('form', { class: 'stack', novalidate: true });
  const state = () => JSON.stringify(collect());
  let saved = state();
  // Taking a change back is no change. Text that is still being typed into a
  // list must stay where it is, but collect() would make an entry of it.
  const touch = () => { bar.hidden = ![...el.querySelectorAll('.tags input')].some((i) => i.value.trim()) && state() === saved; };
  el.addEventListener('input', touch);
  el.addEventListener('change', touch);
  el.addEventListener('submit', (event) => {
    event.preventDefault();
    if (bar.hidden) return; // Enter in an unchanged form
    busy(save, async () => {
      const sent = collect();
      try {
        const result = await api.put(path, sent);
        saved = JSON.stringify(sent);
        touch(); // something may have been changed meanwhile
        toast(t('Saved'), 'ok');
        refreshStatus().catch(() => {});
        done?.(result);
      } catch (err) {
        showFormError(err, fields, fallback || Object.values(fields)[0]);
      }
    });
  });
  view.unsaved = () => !bar.hidden;
  return { el, touch, bar };
}

const lines = (area) => area.value.split('\n').map((s) => s.trim()).filter(Boolean);
const area = (value, props) => h('textarea', { class: 'textarea mono', spellcheck: 'false', autocapitalize: 'none', wrap: 'off', ...props, value: value.join('\n') });
const num = (value, props) => input({ type: 'number', inputmode: 'numeric', value, ...props });

// ------------------------------------------------------------------- Servers

const providers = [
  ['Cloudflare', 'https://dns.cloudflare.com/dns-query', t('fast, does not store your address')],
  ['Quad9', 'https://dns.quad9.net/dns-query', t('blocks malware, non-profit from Switzerland')],
  ['Google', 'https://dns.google/dns-query', t('fast and reliable')],
  ['AdGuard', 'https://unfiltered.adguard-dns.com/dns-query', t('without filtering')],
  ['Mullvad', 'https://dns.mullvad.net/dns-query', t('focus on privacy')],
  ['Yandex', 'tls://common.dot.dns.yandex.net', t('servers in Russia')],
];

async function servers(view) {
  const data = await api.get('/dns', null, { signal: view.signal });
  const s = data.settings;
  const upstreams = area(s.upstreams, { rows: 6 });
  const bootstrap = tagsInput({ values: s.bootstrap_dns, placeholder: '1.1.1.1' });
  const fallback = tagsInput({ values: s.fallback_servers, placeholder: '9.9.9.9' });
  const mode = select([
    ['load_balance', t('The fastest server (recommended)')], ['parallel', t('Ask all servers at once')], ['sequential', t('In the given order')]], s.upstream_mode);
  const timeout = num(s.upstream_timeout, { min: 1, max: 60 });
  const router = input({ value: s.local_router, class: 'mono', placeholder: t('found automatically'), inputmode: 'decimal' });
  const flags = { local_names: s.local_names };
  const bind = input({ value: s.bind_host, class: 'mono', placeholder: '0.0.0.0' });
  const port = num(s.port, { min: 1, max: 65535 });
  const fields = {
    upstreams: field(t('DNS servers'), upstreams, { hint: t('One per line. Encrypted servers (https:// or tls://) hide your queries from the internet provider.') }),
    upstream_mode: field(t('How servers are used'), mode),
    upstream_timeout: field(t('Longest wait in seconds'), timeout),
    bootstrap_dns: field(t('Servers to find encrypted servers'), bootstrap, { hint: t('Only IP addresses. They resolve names such as dns.google.') }),
    fallback_servers: field(t('Reserve servers'), fallback, { hint: t('Used when all servers above fail.') }),
    local_router: field(t('Address of the router'), router, { hint: t('Only needed when another device knows the names.') }),
    bind_host: field(t('Listen address'), bind, { hint: t('0.0.0.0 means all network cards') }),
    port: field(t('Port'), port, { hint: t('Devices expect port 53') }),
  };
  const state = h('div');

  // Servers for certain domains: a row per group
  const rows = h('div', { class: 'stack' });
  const addRow = (group = { domains: [], upstreams: [] }) => {
    const domains = tagsInput({ values: group.domains.map((d) => fmt.domain(d, true)), placeholder: 'company.example', label: t('Domains') });
    const list = tagsInput({ values: group.upstreams, placeholder: '10.0.0.53', label: t('DNS servers') });
    const row = h('div', { class: 'box pair top' }, field(t('Domains'), domains), field(t('DNS servers'), list),
      button({ label: t('Remove'), icon: 'trash', kind: 'ghost', small: true, iconOnly: true, onClick: () => { row.remove(); fields.domain_servers.setError(''); f.touch(); } }));
    row.value = () => ({ domains: domains.values(), upstreams: list.values() });
    rows.append(row);
    return row;
  };
  (s.domain_servers || []).forEach(addRow);
  fields.domain_servers = field(t('Servers for certain domains'), h('div', { class: 'stack' }, rows, h('div', null, button({ label: t('Add domains'), icon: 'plus', small: true, onClick: () => { addRow().querySelector('input').focus(); f.touch(); } }))),
    { hint: t('For example the domain of your company with its own DNS server. All subdomains are included.') });

  const f = form(view, fields, () => ({
    ...flags, upstreams: lines(upstreams), upstream_mode: mode.value, upstream_timeout: Number(timeout.value), bootstrap_dns: bootstrap.values(), fallback_servers: fallback.values(),
    domain_servers: [...rows.children].map((r) => r.value()).filter((g) => g.domains.length || g.upstreams.length), local_router: router.value.trim(),
    bind_host: bind.value.trim(), port: Number(port.value),
  }), { done: drawState });
  const syncNames = () => { fields.local_router.hidden = !flags.local_names; };
  syncNames();

  const results = h('div', { role: 'status' });
  const test = button({ label: t('Test servers'), icon: 'activity', onClick: async () => {
    const list = await api.post('/dns/test-upstreams', { upstreams: lines(upstreams), bootstrap: bootstrap.values() });
    replace(results, h('ul', { class: 'results' }, list.map((r) => h('li', null, r.ok ? h('span', { class: 'ok' }, icon('ok')) : h('span', { class: 'bad' }, icon('error')),
      h('code', { class: 'grow break' }, r.upstream), h('span', { class: r.ok ? 'num muted' : 'small bad' }, r.ok ? fmt.ms(r.elapsed_ms) : tServer(r.error))))));
  } });
  const add = button({ label: t('Popular servers'), icon: 'plus', 'aria-haspopup': 'menu', onClick: () => menu(add, providers.map(([name, address, text]) => ({
    label: `${name} — ${text}`, checked: lines(upstreams).includes(address),
    onClick: () => {
      const now = lines(upstreams);
      upstreams.value = (now.includes(address) ? now.filter((a) => a !== address) : [...now, address]).join('\n');
      fields.upstreams.setError('');
      f.touch();
    },
  }))) });

  function drawState(d) {
    replace(state, d.error && notice(h('span', null, h('b', null, t('The DNS server is not working. ')), tServer(d.error)), 'bad'), (d.warnings || []).map((w) => notice(tServer(w), 'warn')),
      d.upstreams.some((u) => u.queries) && card({ title: t('State of the servers') }, h('ul', { class: 'results' }, d.upstreams.map((u) => h('li', null,
        h('span', { class: u.healthy ? 'ok' : 'bad' }, icon(u.healthy ? 'ok' : 'error')), h('code', { class: 'grow break' }, u.address), u.fallback && badge(t('Reserve server')),
        h('span', { class: 'muted small num nowrap' }, u.queries ? `${tn(u.queries, '{n} query|{n} queries')} · ${fmt.ms(u.avg_ms)}` : t('not used yet')),
        !u.healthy && u.last_error && h('span', { class: 'small bad break full' }, tServer(u.last_error)))))));
    state.className = state.childNodes.length ? 'stack' : '';
  }
  drawState(data);

  replace(f.el,
    card({ title: t('Servers that answer the queries'), actions: [add, test] }, h('div', { class: 'stack' }, fields.upstreams, results, h('div', { class: 'form-grid' }, fields.upstream_mode, fields.upstream_timeout))),
    card({ title: t('Additional servers') }, h('div', { class: 'stack' }, h('div', { class: 'form-grid' }, fields.bootstrap_dns, fields.fallback_servers), fields.domain_servers)),
    card({ title: t('Home network') }, h('div', { class: 'stack' },
      setting(t('Names of the devices'), t('The router is asked for them. The lists then show names instead of addresses, and devices can be reached by name, for example printer.lan.'),
        toggle({ checked: flags.local_names, label: t('Names of the devices'), onChange: (v) => { flags.local_names = v; syncNames(); } })),
      h('div', { class: 'form-grid' }, fields.local_router))),
    card({ title: t('Address of this server') }, h('div', { class: 'form-grid' }, fields.bind_host, fields.port)),
    f.bar);
  return h('div', { class: 'stack' }, state, f.el);
}

// ---------------------------------------------------------- Blocking and cache

async function blocking(view) {
  const data = await api.get('/dns', null, { signal: view.signal });
  const s = data.settings;
  const mode = select([
    ['default', t('Zero address (recommended)')], ['nxdomain', t('“Domain does not exist”')], ['refused', t('Refuse the query')], ['custom_ip', t('Own address')]], s.blocking_mode);
  const ip4 = input({ value: s.blocking_ipv4, class: 'mono', placeholder: '192.168.1.10' });
  const ip6 = input({ value: s.blocking_ipv6, class: 'mono', placeholder: 'fd00::10' });
  const ttl = num(s.blocked_response_ttl, { min: 1, max: 86400 });
  const size = num(s.cache_size, { min: 100 });
  const min = num(s.cache_ttl_min, { min: 0 });
  const max = num(s.cache_ttl_max, { min: 0 });
  const rate = num(s.rate_limit, { min: 0 });
  const flags = { cache_enabled: s.cache_enabled, cache_optimistic: s.cache_optimistic, enable_ipv6: s.enable_ipv6, rebinding_protection: s.rebinding_protection };
  const flag = (key, label, after) => toggle({ checked: flags[key], label, onChange: (v) => { flags[key] = v; after?.(); } });
  const fields = {
    blocking_mode: field(t('Answer for blocked domains'), mode, { hint: t('With the zero address a blocked page fails at once, without waiting.') }),
    blocking_ipv4: field(t('IPv4 address'), ip4), blocking_ipv6: field(t('IPv6 address'), ip6),
    blocked_response_ttl: field(t('Devices remember a block for (seconds)'), ttl, { hint: t('After allowing a domain it works again after this time.') }),
    cache_size: field(t('Number of answers'), size), cache_ttl_min: field(t('Shortest storage time (seconds)'), min), cache_ttl_max: field(t('Longest storage time (seconds)'), max),
    rate_limit: field(t('Queries per second and device'), rate, { hint: t('0 means no limit') }),
  };
  const f = form(view, fields, () => ({
    ...flags, blocking_mode: mode.value, blocking_ipv4: ip4.value.trim(), blocking_ipv6: ip6.value.trim(), blocked_response_ttl: Number(ttl.value),
    cache_size: Number(size.value), cache_ttl_min: Number(min.value), cache_ttl_max: Number(max.value), rate_limit: Number(rate.value),
  }));
  const own = h('div', { class: 'form-grid full' }, fields.blocking_ipv4, fields.blocking_ipv6);
  const cacheFields = h('div', { class: 'form-grid' }, fields.cache_size, h('span'), fields.cache_ttl_min, fields.cache_ttl_max);
  const optimistic = setting(t('Answer immediately, refresh later'), t('Expired answers are used at once while the new one is fetched in the background. Pages open faster.'), flag('cache_optimistic', t('Answer immediately, refresh later')));
  const sync = () => { own.hidden = mode.value !== 'custom_ip'; optimistic.hidden = cacheFields.hidden = !flags.cache_enabled; };
  mode.addEventListener('change', sync);
  const c = data.cache;
  replace(f.el,
    card({ title: t('Blocking') }, h('div', { class: 'form-grid' }, fields.blocking_mode, fields.blocked_response_ttl, own)),
    card({ title: t('Cache'), text: c.hits + c.misses > 0 ? t('{n} answers stored, {share} of the queries were answered from the cache', { n: fmt.number(c.entries), share: fmt.percent(c.hits, c.hits + c.misses) }) : t('Known answers are given at once, without asking another server'),
      actions: button({ label: t('Clear cache'), icon: 'trash', small: true, onClick: async () => { await api.post('/dns/cache/clear'); toast(t('The cache is empty now'), 'ok'); } }) }, h('div', { class: 'stack' }, h('div', null,
      setting(t('Use the cache'), null, flag('cache_enabled', t('Use the cache'), sync)), optimistic), cacheFields)),
    card({ title: t('Security and limits') }, h('div', { class: 'stack' }, h('div', null,
      setting(t('Protect the home network from web sites'), t('Answers of the internet that lead to devices at home are blocked. Web sites use this trick to reach routers and cameras through your browser (DNS rebinding).'), flag('rebinding_protection', t('Protect the home network from web sites'))),
      setting(t('Resolve IPv6 addresses'), t('Turn this off only if your internet connection has problems with IPv6.'), flag('enable_ipv6', t('Resolve IPv6 addresses')))), h('div', { class: 'form-grid' }, fields.rate_limit))),
    f.bar);
  sync();
  return f.el;
}

// --------------------------------------------------------------- Encryption

async function encryption(view) {
  const data = await api.get('/dns', null, { signal: view.signal });
  const s = data.settings;
  const cert = input({ value: s.doh_cert || s.dot_cert, class: 'mono', placeholder: '/etc/letsencrypt/live/example.com/fullchain.pem' });
  const key = input({ value: s.doh_key || s.dot_key, class: 'mono', placeholder: '/etc/letsencrypt/live/example.com/privkey.pem' });
  const dohPort = num(s.doh_port, { min: 1, max: 65535 });
  const dotPort = num(s.dot_port, { min: 1, max: 65535 });
  const flags = { doh_enabled: s.doh_enabled, dot_enabled: s.dot_enabled };
  const certField = field(t('Certificate file'), cert);
  const fields = {
    doh_cert: certField, dot_cert: certField, doh_key: field(t('Key file'), key), doh_port: field(t('Port for DNS-over-HTTPS'), dohPort), dot_port: field(t('Port for DNS-over-TLS'), dotPort),
  };
  const f = form(view, fields, () => ({
    ...flags, doh_port: Number(dohPort.value), dot_port: Number(dotPort.value), doh_cert: cert.value.trim(), dot_cert: cert.value.trim(), doh_key: key.value.trim(), dot_key: key.value.trim(),
  }), { fallback: certField });

  const info = h('div', { role: 'status' });
  const describe = (c) => replace(info, notice(h('div', null, h('b', null, c.expired ? t('The certificate has expired.') : t('The certificate is valid until {date}.', { date: fmt.longDate(c.not_after) })),
    h('div', { class: 'small break' }, t('For: {names}', { names: (c.names || []).join(', ') || c.subject }), ' · ', c.self_signed ? t('self-signed') : t('issued by {name}', { name: c.issuer }))), c.expired ? 'bad' : c.days_left < 14 ? 'warn' : 'ok'));
  const check = button({ label: t('Check certificate'), icon: 'search', onClick: async () => {
    replace(info);
    try { describe(await api.post('/tls/check', { cert: cert.value, key: key.value })); } catch (err) { showFormError(err, fields, certField); }
  } });
  const create = button({ label: t('Create own certificate'), icon: 'key', onClick: async () => {
    const res = await api.post('/tls/self-signed');
    cert.value = res.cert;
    key.value = res.key;
    certField.setError('');
    f.touch();
    describe(res.info);
  } });
  const flag = (id, title, text) => setting(title, text, toggle({ checked: flags[id], label: title, onChange: (v) => { flags[id] = v; } }));

  replace(f.el,
    notice(t('Devices in your home do not need this. It is useful for protection on the road and for “Private DNS” on Android. The ports must then be reachable from the internet.')),
    card({ title: t('Encrypted DNS for your devices') }, h('div', { class: 'stack' }, h('div', null,
      flag('doh_enabled', 'DNS-over-HTTPS', t('For browsers, Windows 11, iPhone and iPad')), flag('dot_enabled', 'DNS-over-TLS', t('For “Private DNS” on Android'))),
    h('div', { class: 'form-grid' }, fields.doh_port, fields.dot_port))),
    card({ title: t('Certificate'), text: t('Files on the server. A renewed certificate is loaded automatically.'), actions: [create, check] }, h('div', { class: 'stack' }, h('div', { class: 'form-grid' }, certField, fields.doh_key), info,
      h('p', { class: 'muted small' }, t('Phones and browsers accept only certificates of a public authority, for example a free one from Let’s Encrypt. An own certificate must be installed on every device.')))),
    f.bar);
  return h('div', { class: 'stack' }, (data.warnings || []).map((w) => notice(tServer(w), 'warn')), f.el);
}

// ------------------------------------------------------------------- Access

async function access(view) {
  const a = await api.get('/access', null, { signal: view.signal });
  const allowed = area(a.allowed_clients, { rows: 4, placeholder: '192.168.1.0/24' });
  const denied = area(a.disallowed_clients, { rows: 4, placeholder: '192.168.1.66' });
  const hosts = area(a.blocked_hosts.map((d) => fmt.domain(d, true)), { rows: 4, placeholder: 'version.bind' });
  const hint = t('One IP address, network or ClientID per line');
  const fields = {
    allowed_clients: field(t('Only these devices may use the server'), allowed, { hint: `${hint}. ${t('Leave empty to allow all devices.')}` }),
    disallowed_clients: field(t('These devices may not use the server'), denied, { hint }),
    blocked_hosts: field(t('Domains that are never answered'), hosts, { hint: t('Queries for them are refused. Use “My rules” to block sites.') }),
  };
  let localOnly = a.local_only;
  const home = setting(t('Answer only the home network'), t('Open DNS servers are abused for attacks on others. Away from home use encrypted DNS: the server always answers it.'),
    toggle({ checked: localOnly, label: t('Answer only the home network'), onChange: (v) => { localOnly = v; } }));
  const sync = () => { home.hidden = lines(allowed).length > 0; }; // the list decides alone
  allowed.addEventListener('input', sync);
  sync();
  const f = form(view, fields, () => ({ local_only: localOnly, allowed_clients: lines(allowed), disallowed_clients: lines(denied), blocked_hosts: lines(hosts) }), { path: '/access' });
  // Leaving out the own network is an easy way to lose the internet
  f.el.addEventListener('submit', async (event) => {
    if (!lines(allowed).length || a.allowed_clients.length || f.el.dataset.sure) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (!await confirmDialog({ title: t('Allow only these devices?'), text: t('All other devices lose the connection to this DNS server and with it usually the internet.'), action: t('Save'), danger: true })) return;
    f.el.dataset.sure = '1';
    f.el.requestSubmit();
  }, true);
  replace(f.el, card({ title: t('Who may use this DNS server') }, h('div', { class: 'stack' }, home, fields.allowed_clients, fields.disallowed_clients)), card({ title: t('Refused queries') }, fields.blocked_hosts), f.bar);
  return f.el;
}
