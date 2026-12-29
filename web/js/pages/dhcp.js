// DHCP server: gives devices their address and tells them to use this server
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tServer } from '../lib/i18n.js';
import { badge, button, card, confirmDialog, empty, field, input, modal, notice, select, showFormError, toast } from '../lib/ui.js';
import { refreshStatus } from '../lib/state.js';
import * as fmt from '../lib/format.js';

const toNumber = (ip) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
const toIP = (n) => [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join('.');

// suggest proposes settings for a network card ("192.168.1.10/24")
function suggest(card) {
  const [ip, bits] = (card?.ipv4?.[0] || '').split('/');
  if (!ip) return null;
  const size = 2 ** (32 - Number(bits));
  const net = Math.floor(toNumber(ip) / size) * size;
  const own = toNumber(ip) - net;
  // The usual upper part of a home network, without the address of this computer
  let [from, to] = size >= 256 ? [100, 200] : [Math.max(2, Math.floor(size / 2)), size - 2];
  if (own >= from && own <= to) { if (own - from > to - own) to = own - 1; else from = own + 1; }
  return { gateway: card.gateway_guess || toIP(net + 1), mask: toIP(2 ** 32 - size), from: toIP(net + from), to: toIP(net + to) };
}

export default async function dhcp(view) {
  let data = await api.get('/dhcp', null, { signal: view.signal });
  const top = h('div');
  const devices = h('div');
  const reload = async () => { data = await api.get('/dhcp', null, { signal: view.signal }); draw(); };

  // ---------------------------------------------------------------- Settings
  const c = data.config;
  const usable = data.interfaces.filter((i) => i.up && i.ipv4?.length);
  const names = usable.map((i) => [i.name, `${i.name} (${i.ipv4[0]})`]);
  if (c.interface_name && !usable.some((i) => i.name === c.interface_name)) names.push([c.interface_name, t('{name} (not connected)', { name: c.interface_name })]);
  const card0 = select(names, c.interface_name || usable[0]?.name);
  const mono = (value, placeholder) => input({ class: 'mono', value: value || '', placeholder, inputmode: 'decimal' });
  const gateway = mono(c.gateway_ip, '192.168.1.1');
  const mask = mono(c.subnet_mask, '255.255.255.0');
  const from = mono(c.range_start, '192.168.1.100');
  const to = mono(c.range_end, '192.168.1.200');
  const lease = select([[3600, t('1 hour')], [43200, t('12 hours')], [86400, t('1 day')], [604800, t('1 week')],
    ...([3600, 43200, 86400, 604800].includes(c.lease_duration) ? [] : [[c.lease_duration, fmt.duration(c.lease_duration)]])], c.lease_duration);
  const fields = {
    interface_name: field(t('Network card'), card0), gateway_ip: field(t('Address of the router'), gateway), subnet_mask: field(t('Subnet mask'), mask),
    range_start: field(t('First address for devices'), from), range_end: field(t('Last address for devices'), to), lease_duration: field(t('Validity of an address'), lease),
  };
  const fill = () => {
    const s = suggest(usable.find((i) => i.name === card0.value));
    if (!s) return;
    [gateway.value, mask.value, from.value, to.value] = [s.gateway, s.mask, s.from, s.to];
    Object.values(fields).forEach((f) => f.setError(''));
  };
  if (!c.range_start && !c.gateway_ip) fill();
  card0.addEventListener('change', fill);

  const values = () => ({ interface_name: card0.value, gateway_ip: gateway.value, subnet_mask: mask.value, range_start: from.value, range_end: to.value, lease_duration: Number(lease.value) });
  const put = async (enabled) => {
    try {
      data = await api.put('/dhcp', { ...values(), enabled });
    } catch (err) {
      showFormError(err, fields, fields.interface_name);
      await reload().catch(() => {});
      return;
    }
    draw();
    refreshStatus().catch(() => {});
    toast(enabled ? t('The DHCP server is running') : t('Saved'), 'ok');
  };

  function draw() {
    const { status } = data;
    top.className = 'stack';
    replace(top, card({}, h('div', { class: 'verdict' },
      h('div', { class: `hero-mark ${status.running ? '' : status.enabled ? 'bad' : 'neutral'}` }, icon(status.running ? 'check' : status.enabled ? 'error' : 'network')),
      h('div', { class: 'grow' }, h('h2', null, status.running ? t('The DHCP server is running') : status.enabled ? t('The DHCP server is not working') : t('The DHCP server is turned off')),
        h('p', { class: 'soft' }, status.running ? t('{n} of {total} addresses are in use.', { n: status.leases, total: status.pool_size })
          : status.error ? tServer(status.error) : t('Your router gives the devices their addresses. If it does not let you change the DNS server, S.O.W.A Security can take over this task.'))),
      button(status.enabled ? { label: t('Turn off'), icon: 'power', onClick: () => stop() } : { label: t('Turn on'), icon: 'power', kind: 'primary', onClick: () => start() }))),
    status.other_server && notice(t('Some devices still get their address from {ip}. Turn off the DHCP server there: two servers in one network disturb each other.', { ip: status.other_server }), 'warn'));

    replace(devices, card({ title: t('Devices'), text: t('Addresses given out and reservations'), actions: button({ label: t('Reserve address'), icon: 'plus', small: true, onClick: () => reserve(null) }), flush: true },
      data.leases.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', null, h('tr', null, [t('Name'), t('Address'), t('MAC address'), t('Valid')].map((n, i) => h('th', { class: i > 1 ? 'hide-s' : null }, n)), h('th', null, h('span', { class: 'sr-only' }, t('Actions'))))),
        h('tbody', null, data.leases.map((l) => h('tr', null, h('td', { class: 'break' }, l.hostname || h('span', { class: 'muted' }, t('no name'))), h('td', { class: 'mono' }, l.ip), h('td', { class: 'mono hide-s' }, l.mac),
          h('td', { class: 'hide-s' }, l.static ? badge(t('Reserved'), 'accent', 'lock') : h('span', { class: 'muted' }, t('until {time}', { time: fmt.dateTime(l.expires) }))),
          h('td', null, h('div', { class: 'actions' }, l.static
            ? [button({ label: t('Edit'), icon: 'pencil', kind: 'ghost', small: true, iconOnly: true, onClick: () => reserve(l) }), button({ label: t('Delete'), icon: 'trash', kind: 'ghost', small: true, iconOnly: true, onClick: () => release(l) })]
            : button({ label: t('Reserve'), icon: 'lock', kind: 'ghost', small: true, onClick: () => reserve(l) }))))))))
        : empty('devices', t('No devices yet'), data.status.running ? t('Devices appear here when they connect to the network the next time.') : t('You can already reserve addresses now.'))));
  }

  async function start() {
    let found;
    try {
      found = await api.post('/dhcp/check', values());
    } catch (err) {
      showFormError(err, fields, fields.interface_name);
      return;
    }
    const problems = [
      found.other_server && t('Another DHCP server is active in this network: {ip}, usually the router. Turn it off first: two servers in one network disturb each other.', { ip: found.other_server }),
      found.dynamic && t('The address {ip} of this computer was assigned and can change. First enter a fixed address in the network settings of the operating system.', { ip: found.server_ip }),
      !found.dns_ok && t('Other devices cannot reach the DNS server, so they would have no internet. It must run on port 53 and use the listen address 0.0.0.0.'),
    ].filter(Boolean);
    if (!await confirmDialog({
      title: t('Turn on the DHCP server?'), danger: problems.length > 0, action: problems.length ? t('Turn on anyway') : t('Turn on'),
      body: h('div', { class: 'stack' }, problems.map((p) => notice(p, 'warn')),
        h('p', { class: 'soft' }, t('This computer has to stay switched on, otherwise devices do not get into the network.'))),
    })) return;
    await put(true);
  }

  async function stop() {
    if (!await confirmDialog({ title: t('Turn off the DHCP server?'), action: t('Turn off'), text: t('Turn on the DHCP server of your router again. Without one, devices do not get an address.') })) return;
    await put(false);
  }

  async function release(l) {
    if (!await confirmDialog({ title: t('Delete this reservation?'), text: `${l.hostname || l.mac} → ${l.ip}`, action: t('Delete') })) return;
    await api.del('/dhcp/static', { mac: l.mac });
    await reload();
  }

  function reserve(l) {
    const name = input({ value: l?.hostname || '', placeholder: 'printer' });
    const mac = input({ class: 'mono', value: l?.mac || '', placeholder: 'AA:BB:CC:DD:EE:FF', disabled: !!l });
    const ip = input({ class: 'mono', value: l?.ip || '', placeholder: '192.168.1.50' });
    const f = { hostname: field(t('Name'), name, { hint: t('Letters, digits and hyphens') }), mac: field(t('MAC address'), mac), ip: field(t('Address'), ip) };
    const el = modal({
      title: t('Reserve address'), body: h('div', { class: 'stack' }, h('p', { class: 'soft' }, t('The device always gets this address.')), f.mac, f.ip, f.hostname),
      foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Save'), kind: 'primary', type: 'submit' })],
      onSubmit: async () => {
        try {
          await api.post('/dhcp/static', { mac: mac.value, ip: ip.value, hostname: name.value });
          el.close();
          await reload();
          toast(t('The address is reserved'), 'ok');
        } catch (err) { showFormError(err, f, f.ip); }
      },
    });
  }

  draw();
  view.every(15000, () => (document.querySelector('dialog[open]') ? null : reload()));
  return h('div', { class: 'stack' }, top,
    usable.length === 0 && notice(t('No network card with an IPv4 address was found.'), 'warn'),
    card({
      title: t('Settings'), text: t('Suggested automatically for the selected network card'),
      foot: [button({ label: t('Suggest again'), icon: 'refresh', kind: 'ghost', onClick: fill }), h('span', { class: 'grow' }), button({ label: t('Save'), kind: 'primary', onClick: () => put(data.status.enabled) })],
    }, h('div', { class: 'form-grid' }, Object.values(fields))),
    devices);
}
