// Connect devices: addresses, step-by-step instructions and a check whether
// the current device already uses the server
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t } from '../lib/i18n.js';
import { button, card, copyButton, notice, tabs } from '../lib/ui.js';
import * as fmt from '../lib/format.js';

// lanAddresses returns the addresses other devices can use, the most likely
// one first
export function lanAddresses(status) {
  const bind = status.dns.bind;
  if (bind && bind !== '0.0.0.0' && bind !== '::') return [bind];
  return status.addresses?.length ? status.addresses : [location.hostname];
}

const onlyLocal = (status) => /^(127\.|::1$|localhost$)/.test(status.dns.bind || '');

// addressFor returns the address to enter in a device. 127.0.0.1 only leads
// the computer itself to the server.
const addressFor = (status, own) => (onlyLocal(status) && !own && status.addresses?.[0]) || lanAddresses(status)[0];

export const addressList = (status) => h('div', { class: 'stack-s' },
  onlyLocal(status) && notice(h('div', { class: 'row-wrap between' }, h('span', { class: 'grow' }, h('b', null, t('The DNS server only answers this computer.')), ' ', t('To protect other devices, it has to answer the whole network.')),
    button({ label: t('Answer the whole network'), small: true, onClick: async () => { await api.put('/dns', { bind_host: '0.0.0.0' }); location.reload(); } })), 'warn'),
  status.dns.port !== 53 && notice(t('The server uses port {port}. Most devices only work with port 53.', { port: status.dns.port }), 'warn'),
  lanAddresses(status).slice(0, 4).map((ip, i) => h('div', { class: 'address' }, icon('server'), h('code', null, ip),
    i === 0 && status.addresses?.length > 1 && !onlyLocal(status) && h('span', { class: 'muted small hide-s' }, t('main address')), copyButton(ip))),
  status.temporary && !onlyLocal(status) && notice(t('This address was assigned by the router and can change. Then all devices would lose their DNS server. Reserve it in the router, or enter a fixed address in the network settings of this computer.'), 'warn'));

const howto = (...steps) => h('ol', { class: 'howto' }, steps.map((s) => h('li', null, s)));

export const routerSteps = (status) => howto(
  t('Open the settings of your router. The address is often 192.168.0.1 or 192.168.1.1 and printed on the bottom of the router.'),
  t('Find the DNS settings, usually under “LAN”, “Local network” or “DHCP server”.'),
  t('Enter {ip} as the primary DNS server. Leave the secondary one empty or enter the same address: another server would bypass the protection.', { ip: addressFor(status) }),
  t('Save and reconnect your devices to the network (or restart them).'));

// deviceCheck tells whether the device in front of the user is protected
export function deviceCheck(status) {
  const box = h('div', { role: 'status' });
  const draw = (s) => {
    const you = s.you || {};
    const recent = you.last_query && Date.now() / 1000 - you.last_query < 3600;
    const again = button({ label: t('Check again'), icon: 'refresh', small: true, onClick: async () => draw(await api.get('/status')) });
    let content;
    if (you.last_query === undefined) content = notice(t('This cannot be checked while addresses in the query log are anonymised.'));
    else if (recent) content = notice(h('span', null, h('b', null, t('This device is protected.')), ' ', t('Its last query came {ago}.', { ago: fmt.ago(you.last_query) })), 'ok');
    else {
      content = notice(h('div', { class: 'row-wrap between' }, h('span', { class: 'grow' }, h('b', null, t('This device does not use S.O.W.A Security yet.')), ' ',
        t('After changing the settings open any web site and check again.')), again), 'warn');
    }
    replace(box, content);
  };
  draw(status);
  return box;
}

const devices = {
  router: [t('Router'), 'router'],
  windows: ['Windows', 'monitor'],
  macos: ['macOS', 'laptop'],
  ios: ['iPhone, iPad', 'phone'],
  android: ['Android', 'phone'],
  linux: ['Linux', 'terminal'],
};

function guess() {
  const ua = navigator.userAgent;
  if (/android/i.test(ua)) return 'android';
  if (/iphone|ipad/i.test(ua) || (/macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
  if (/windows/i.test(ua)) return 'windows';
  if (/macintosh/i.test(ua)) return 'macos';
  return 'linux';
}

function instructions(id, status) {
  const ip = addressFor(status, id === guess() && status.you?.local);
  switch (id) {
    case 'windows': return howto(
      t('Open “Settings” → “Network & internet” and choose your connection (Wi-Fi or Ethernet), then “Hardware properties”.'),
      t('Next to “DNS server assignment” press “Edit” and choose “Manual”.'),
      t('Turn on IPv4 and enter {ip} as the preferred DNS server. Leave the alternate one empty.', { ip }),
      t('Save. If an IPv6 address of the provider is shown as DNS server, turn IPv6 to “Manual” as well and leave it off.'));
    case 'macos': return howto(
      t('Open “System Settings” → “Network”, choose your connection and press “Details…”.'),
      t('Open “DNS”, remove the existing servers with “–” and add {ip} with “+”.', { ip }),
      t('Confirm with “OK”.'));
    case 'ios': return howto(
      t('Open “Settings” → “Wi-Fi” and tap the ⓘ next to your network.'),
      t('Tap “Configure DNS” and choose “Manual”.'),
      t('Delete the existing servers, add {ip} and tap “Save”.', { ip }),
      t('If iCloud Private Relay is on, turn it off for this network, otherwise it bypasses the protection.'));
    case 'android': return howto(
      t('Open “Settings” → “Network & internet” → “Private DNS” and choose “Off”, otherwise Android uses another server.'),
      t('Open the settings of your Wi-Fi network and choose “IP settings” → “Static”.'),
      t('Enter {ip} as “DNS 1”, remove “DNS 2” and save.', { ip }));
    case 'linux': return howto(
      t('Open the network settings of your desktop, choose the connection and turn off automatic DNS in the IPv4 tab. Enter {ip}.', { ip }),
      h('div', { class: 'stack-s' }, h('span', null, t('Or use the terminal with NetworkManager (replace the name of the connection):')),
        h('pre', { class: 'console' }, `nmcli con mod "Wired connection 1" ipv4.dns "${ip}" ipv4.ignore-auto-dns yes\nnmcli con up "Wired connection 1"`)));
    default: return h('div', { class: 'stack' }, h('p', { class: 'soft' }, t('This is the best way: every device in the network is protected without any changes to it, also TVs and game consoles.')), routerSteps(status),
      notice(h('span', null, t('Your router does not let you change the DNS server?'), ' ', h('a', { href: '#/dhcp' }, t('Use the DHCP server of S.O.W.A Security instead')), '.')));
  }
}

// help lists the usual reasons why something does not work
function help({ os, dns, install }) {
  const item = (title, ...body) => h('details', { class: 'fold' }, h('summary', null, title), h('div', { class: 'stack-s soft' }, body));
  const p = (text, ...more) => h('p', null, text, ' ', more);
  const terminal = (command) => h('pre', { class: 'console' }, command);
  return card({ title: t('If something does not work') },
    item(t('The devices get no answer'), os === 'windows'
      ? [p(t('The firewall of the computer with S.O.W.A Security has to let the queries in. Open “Settings” → “Network & internet” there, choose the connection and set the type of the network to “Private network”.')),
        p(t('Then search the Start menu for “Allow an app through Windows Firewall” and allow “sowa-security” for private networks.'))]
      : [p(t('The firewall of the computer with S.O.W.A Security has to let in the queries to port {port} (UDP and TCP).', { port: dns.port })),
        os === 'linux' && terminal(`sudo ufw allow ${dns.port}`)]),
    item(t('Ads are still shown'),
      p(t('Devices remember earlier answers for a while. Close the browser or the app completely, or restart the device.')),
      p(t('Some browsers ask a DNS server of their own. Turn off “Use secure DNS” in the privacy settings of Chrome and Edge and “DNS over HTTPS” in Firefox.'), h('a', { href: '#/family' }, t('Or block the ways around the filter on the page “Family”')), '.'),
      p(t('Many routers also give the devices a DNS server over IPv6, which bypasses the protection. Turn it off in the IPv6 settings of the router.')),
      p(t('A VPN on the device bypasses the protection as well.')),
      p(t('A DNS server cannot block ads that come from the same address as the content, for example in YouTube. A blocker in the browser helps there.'))),
    item(t('A web site or an app does not work any more'),
      p(t('Open the site or the app and look which queries were blocked at the same moment. Press “Allow” at the entry that belongs to it.'), h('a', { href: '#/log?status=blocked' }, t('Show the blocked queries')))),
    item(t('Without this computer the internet does not work'),
      p(t('The devices find no web sites without S.O.W.A Security. The computer has to stay switched on and must not go to sleep.')),
      install && p(t('Install S.O.W.A Security as a service. Then it needs no window and starts together with the computer, even before anybody signs in.'), h('a', { href: '#/settings/system' }, t('Show how'))),
      p(t('To go back to the state before, choose the automatic DNS server in the router or on the device again.'))));
}

export default async function connect(view) {
  const status = await api.get('/status', null, { signal: view.signal });
  const id = Object.hasOwn(devices, view.path[0] || '') ? view.path[0] : 'router';
  const mine = guess();
  const { doh, dot } = status.dns;
  const host = location.hostname;
  // Certificates are not valid for the short name
  const name = location.protocol === 'http:' && status.dns.port === 53 && `http://sowa.lan${location.port ? ':' + location.port : ''}`;

  return h('div', { class: 'stack-l' },
    deviceCheck(status),
    card({ title: t('Address of the DNS server'), text: t('Enter this address in your router or in the settings of a device') },
      addressList(status), name && h('p', { class: 'muted small spaced' }, t('Devices that use this DNS server can also open this interface by its name: {url}', { url: name }))),
    card({ title: t('Instructions') },
      tabs(Object.entries(devices).map(([key, [name]]) => [key === 'router' ? '#/connect' : `#/connect/${key}`, key === mine ? t('{device} (this device)', { device: name }) : name]), id === 'router' ? '#/connect' : `#/connect/${id}`),
      instructions(id, status)),
    help(status),
    card({ title: t('Encrypted DNS'), text: t('For devices outside of your home and for “Private DNS” on Android') },
      doh.enabled || dot.enabled
        ? h('dl', { class: 'props' },
          doh.enabled && [h('dt', null, 'DNS-over-HTTPS'), h('dd', null, h('code', null, `https://${host}${doh.port === 443 ? '' : ':' + doh.port}/dns-query`))],
          dot.enabled && [h('dt', null, 'DNS-over-TLS'), h('dd', null, h('code', null, `tls://${host}${dot.port === 853 ? '' : ':' + dot.port}`))],
          h('dt', null, t('For one device')), h('dd', null, t('Add a ClientID to recognise a device everywhere, for example {url}', { url: `https://${host}/dns-query/anna-phone` })))
        : h('div', { class: 'row-wrap between' }, h('p', { class: 'soft grow' }, t('Encrypted DNS is turned off. It needs a certificate for the name of this server.')),
          h('a', { class: 'btn small', href: '#/dns/encryption' }, t('Set up')))));
}
