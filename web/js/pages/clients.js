// Devices: everything seen in the network and devices with own settings
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tn } from '../lib/i18n.js';
import { badge, button, card, confirmDialog, empty, field, input, menu, modal, notice, searchInput, segmented, setting, showFormError, tagsInput, toast, toggle } from '../lib/ui.js';
import { servicePicker } from './services.js';
import * as fmt from '../lib/format.js';

const isOffline = (c) => c.blocked_until < 0 || c.blocked_until * 1000 > Date.now();

// offlineTimes are the choices to turn off the internet: [text, minutes]
function offlineTimes() {
  const now = new Date();
  const morning = new Date(now.getFullYear(), now.getMonth(), now.getDate() + (now.getHours() < 7 ? 0 : 1), 7);
  return [
    [t('For 30 minutes'), 30], [t('For 1 hour'), 60], [t('For 2 hours'), 120],
    [t('Until {time} in the morning', { time: fmt.time(morning) }), Math.ceil((morning - now) / 60000)],
    [t('Until I turn it on again'), -1],
  ];
}

const logLink = (client, label) => h('a', { href: '#/log?' + new URLSearchParams({ client }) }, label);

export default async function clients(view) {
  let data = await api.get('/clients', null, { signal: view.signal });
  let query = '';
  const host = h('div', { class: 'stack-l' });
  const reload = async () => { data = await api.get('/clients', null, { signal: view.signal }); draw(); };
  const open = (client) => editClient(client, reload);

  async function pause(device, minutes) {
    const c = await api.post('/clients/pause', { ...device, minutes });
    await reload();
    toast(minutes ? t('{name} has no internet now. Connections that are already open can last a little longer.', { name: c.name }) : t('{name} has internet again.', { name: c.name }), 'ok');
  }

  function offlineButton(device) {
    const el = button({ label: t('Turn off the internet'), icon: 'power', kind: 'ghost', small: true, iconOnly: true, 'aria-haspopup': 'menu',
      onClick: () => menu(el, [t('Turn off the internet'), ...offlineTimes().map(([label, minutes]) => ({ label, icon: 'clock', onClick: () => pause(device, minutes) }))]) });
    return el;
  }

  function configured(c) {
    const own = !c.use_global_config;
    const ids = c.ids.filter((id) => id !== c.name).join(', ');
    return h('li', { class: 'wrap-s' }, h('span', { class: 'avatar' }, icon(c.parental_control && own ? 'user' : 'devices')),
      h('div', { class: 'grow' },
        h('div', { class: 'title break' }, logLink(c.name, c.name)),
        h('div', { class: 'meta' }, ids && h('span', { class: 'mono break' }, ids), c.host && h('span', { class: 'mono break' }, fmt.domain(c.host, true)),
          c.queries > 0 && h('span', null, tn(c.queries, '{n} query|{n} queries')), c.last_seen && h('span', null, t('active {ago}', { ago: fmt.ago(c.last_seen) }))),
        h('div', { class: 'chips tight' },
          isOffline(c) && badge(c.blocked_until < 0 ? t('Internet turned off') : t('No internet until {time}', { time: fmt.sameDay(c.blocked_until, new Date()) ? fmt.time(c.blocked_until) : `${fmt.day(c.blocked_until)}, ${fmt.time(c.blocked_until)}` }), 'bad', 'ban'),
          !own && badge(t('Global settings')),
          own && !c.filtering_enabled && badge(t('Filter lists off'), 'warn', 'shield-off'),
          own && c.parental_control && badge(t('Family protection'), 'accent', 'heart'),
          own && c.safe_search && badge(t('Safe search'), 'accent', 'search'),
          own && !c.safe_browsing && badge(t('Safe Browsing off'), 'warn', 'shield-off'),
          !c.use_global_blocked_services && badge(tn(c.blocked_services.length, '{n} service blocked|{n} services blocked'), 'accent', 'apps'),
          c.upstreams.length > 0 && badge(t('Own DNS servers'), 'accent', 'server'))),
      h('div', { class: 'actions' },
        isOffline(c) ? button({ label: t('Turn on'), title: t('Turn on the internet'), icon: 'power', small: true, onClick: () => pause({ id: c.id }, 0) }) : offlineButton({ id: c.id }),
        button({ label: t('Edit'), icon: 'pencil', kind: 'ghost', small: true, iconOnly: true, onClick: () => open(c) }),
        button({ label: t('Delete'), icon: 'trash', kind: 'ghost', small: true, iconOnly: true, onClick: () => remove(c) })));
  }

  function seen(d) {
    const name = d.name || d.hostname;
    const ip = (name || d.client_id) && name !== d.ip && d.ip;
    return h('tr', null,
      h('td', null, h('div', { class: 'strong break' }, logLink(d.client_id || d.ip, name || d.client_id || d.ip), d.router && [' ', badge(t('Router'), '', 'router')], d.own && [' ', badge(t('This server'), '', 'server')]),
        h('div', { class: 'meta' }, [ip, d.mac, d.host && fmt.domain(d.host, true)].filter(Boolean).map((text) => h('span', { class: 'mono break' }, text)),
          h('span', { class: 'only-s' }, tn(d.queries, '{n} query|{n} queries')))),
      h('td', { class: 'nowrap hide-s muted' }, fmt.ago(d.last_seen)),
      h('td', { class: 'right num hide-s' }, fmt.number(d.queries)),
      h('td', { class: 'right num hide-s' }, fmt.percent(d.blocked, d.queries)),
      h('td', null, h('div', { class: 'actions' }, d.configured
        ? button({ label: t('Edit'), icon: 'pencil', kind: 'ghost', small: true, onClick: () => open(data.configured.find((c) => c.id === d.configured)) })
        : [!d.router && offlineButton({ ip: d.ip, client_id: d.client_id }),
          button({ label: t('Set up'), icon: 'plus', small: true, onClick: () => open({ name: name || '', ids: [d.mac || d.client_id || d.ip] }) })])));
  }

  async function remove(c) {
    if (!await confirmDialog({ title: t('Delete the settings of this device?'), text: t('“{name}” will follow the global settings again.', { name: c.name }), action: t('Delete') })) return;
    await api.del(`/clients/${c.id}`);
    await reload();
    toast(t('The device settings were deleted'), 'ok');
  }

  function draw() {
    const match = (...texts) => !query || texts.join(' ').toLowerCase().includes(query);
    const own = data.configured.filter((c) => match(c.name, ...c.ids));
    const others = data.runtime.filter((d) => match(d.name, d.hostname, d.ip, d.mac, d.client_id));
    // The router hides the devices when it only passes on their queries
    const all = data.runtime.reduce((n, d) => n + d.queries, 0);
    const hidden = data.runtime.some((d) => d.router && d.queries > 200 && d.queries > all * 0.8);
    replace(host,
      hidden && notice(t('Almost all queries come from the router. It passes on the queries of the devices, so they cannot be told apart. Enter the DNS server in the DHCP settings of the router (“LAN”), not in the settings of the internet connection (“WAN”).'), 'warn'),
      card({ title: t('Devices with a name or own settings'), flush: true }, own.length ? h('ul', { class: 'list' }, own.map(configured))
        : query ? empty('search', t('Nothing found'))
          : empty('devices', t('No device has own settings'), t('Give devices a name and choose for each one what is blocked, for example stricter rules for the phone of a child.'))),
      card({ title: t('Seen in the network'), text: t('Devices that sent queries to this DNS server'), flush: true }, others.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', null, h('tr', null, h('th', null, t('Device')), h('th', { class: 'hide-s' }, t('Last active')), h('th', { class: 'right hide-s' }, t('Queries')), h('th', { class: 'right hide-s' }, t('Blocked')), h('th', null, h('span', { class: 'sr-only' }, t('Actions'))))),
        h('tbody', null, others.map(seen)))) : query ? empty('search', t('Nothing found'))
        : empty('network', t('No devices yet'), t('Devices appear here as soon as they use this DNS server.'), h('a', { class: 'btn', href: '#/connect' }, icon('plug'), t('Connect devices')))));
  }

  draw();
  view.every(15000, () => (document.querySelector('dialog[open]') ? null : reload()));
  return h('div', null,
    h('div', { class: 'toolbar' }, searchInput({ placeholder: t('Name, address or MAC'), onInput: (v) => { query = v.toLowerCase(); draw(); } }),
      button({ label: t('Add device'), icon: 'plus', kind: 'primary', onClick: () => open({ name: '', ids: [] }) })),
    host);
}

async function editClient(c, reload) {
  const catalog = await api.get('/services');
  const draft = {
    use_global_config: true, filtering_enabled: true, safe_browsing: true, safe_search: false, parental_control: false,
    use_global_blocked_services: true, blocked_services: [], upstreams: [], ...c,
  };
  const name = input({ value: c.name, maxlength: 60, placeholder: t('For example: Anna’s phone') });
  const ids = tagsInput({ values: c.ids, placeholder: '192.168.1.20', label: t('Addresses of the device') });
  const upstreams = h('textarea', { class: 'textarea mono', rows: 3, spellcheck: 'false', value: draft.upstreams.join('\n'), placeholder: 'https://dns.cloudflare.com/dns-query' });
  const fields = {
    name: field(t('Name'), name),
    ids: field(t('Addresses of the device'), ids, { hint: t('IP address, network (192.168.1.0/24), MAC address or ClientID. The MAC address is best because it does not change. Press Enter after each one.') }),
    upstreams: field(t('Own DNS servers'), upstreams, { hint: t('One per line. Leave empty to use the global servers.') }),
  };

  const flag = (key, title, text) => setting(title, text, toggle({ checked: draft[key], label: title, onChange: (v) => { draft[key] = v; } }));
  const own = h('div', { class: 'box' },
    flag('filtering_enabled', t('Filter lists'), t('Ads, trackers and everything else in your lists')),
    flag('safe_browsing', t('Safe Browsing'), t('Malware, phishing and scam sites')),
    flag('parental_control', t('Family protection'), t('The categories and the schedule from the page “Family”')),
    flag('safe_search', t('Safe search'), t('Search engines hide explicit results')));
  own.hidden = draft.use_global_config;
  const mode = segmented([[true, t('Global settings')], [false, t('Own settings')]], draft.use_global_config, (v) => { draft.use_global_config = v; own.hidden = v; }, t('Protection'));

  const picker = h('div', { class: 'box' });
  const drawPicker = () => {
    picker.hidden = draft.use_global_blocked_services;
    if (!picker.hidden && !picker.firstChild) replace(picker, servicePicker({ ...catalog, blocked: draft.blocked_services }, async (ids, block, all) => { draft.blocked_services = all; }));
  };
  drawPicker();
  const serviceMode = segmented([[true, t('Like everywhere')], [false, t('Own selection')]], draft.use_global_blocked_services, (v) => { draft.use_global_blocked_services = v; drawPicker(); }, t('Blocked services'));

  const el = modal({
    title: c.id ? t('Edit device') : t('Add device'), wide: true,
    body: h('div', { class: 'stack-l' },
      !c.id && c.ids.length > 0 && !c.ids[0].includes(':') && notice(t('The address of this device may change. Reserve it in your router or enter the MAC address, otherwise another device may get these settings.')),
      h('div', { class: 'form-grid' }, fields.name, fields.ids),
      h('div', { class: 'stack-s' }, h('span', { class: 'label' }, t('Protection')), mode, own),
      h('div', { class: 'stack-s' }, h('span', { class: 'label' }, t('Blocked services')), serviceMode, picker),
      h('details', { open: draft.upstreams.length > 0 }, h('summary', null, t('Advanced')), fields.upstreams)),
    foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Save'), kind: 'primary', type: 'submit' })],
    onSubmit: async () => {
      const { last_seen, queries, blocked, ...body } = draft; // the activity is not a setting
      Object.assign(body, { name: name.value.trim(), ids: ids.values(), upstreams: upstreams.value.split('\n').map((s) => s.trim()).filter(Boolean) });
      if (!body.name) { fields.name.setError(t('Enter a name')); name.focus(); return; }
      if (!body.ids.length) { fields.ids.setError(t('Enter at least one address')); return; }
      try {
        await (c.id ? api.put(`/clients/${c.id}`, body) : api.post('/clients', body));
        el.close();
        await reload();
        toast(t('Saved'), 'ok');
      } catch (err) { showFormError(err, fields, fields.name); }
    },
  });
}
