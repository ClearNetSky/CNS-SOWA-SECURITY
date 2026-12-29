// Readable names for the codes used by the server
import { h } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';
import { badge } from './ui.js';

// Results of a query: [name, badge style, icon]
const statuses = {
  processed: [t('Allowed'), '', 'check'],
  allowed: [t('Allowed by a rule'), 'ok', 'check'],
  blocked: [t('Blocked'), 'bad', 'ban'],
  rewritten: [t('Rewritten'), 'accent', 'swap'],
  safesearch: [t('Safe search'), 'accent', 'search'],
  error: [t('Error'), 'warn', 'warning'],
  refused: [t('Refused'), 'warn', 'lock'],
};

export const statusBadge = (status) => {
  const [name, kind, image] = statuses[status] || [status, '', 'info'];
  return badge(name, kind, image);
};

const reasons = {
  rewrite: t('DNS rewrite'),
  custom_allow: t('Your exception'),
  custom_block: t('Your rule'),
  allowlist: t('Allowlist'),
  list_allow: t('Exception in a filter list'),
  blocklist: t('Filter list'),
  service: t('Blocked service'),
  parental: t('Family protection'),
  schedule: t('Internet schedule'),
  safesearch: t('Safe search'),
  safebrowsing: t('Dangerous site'),
  device: t('Internet turned off for the device'),
  rebinding: t('Points into the home network'),
  local: t('Name in the home network'),
  canary: t('Way around the filter'),
  ipv6_disabled: t('IPv6 is turned off'),
  upstream: t('No answer from the DNS servers'),
  domain: t('The domain is out of order'),
  access: t('No access for this device'),
  outside: t('Query from the internet'),
  rate_limit: t('Too many queries'),
  blocked_host: t('Refused domain'),
  any: t('Unsupported query'),
  class: t('Unsupported query'),
};

export const reasonName = (reason) => reasons[reason] || reason;

// noResult explains an answer without a result
export const noResult = (rcode) => ({
  NOERROR: t('There are no records of this type.'),
  NXDOMAIN: t('This domain does not exist.'),
  SERVFAIL: t('The name servers of this domain do not answer, or its DNSSEC signature is wrong.'),
}[rcode] || '');

// Parental categories: id → [name, description, icon, setting]
export const categories = {
  adult: [t('Adult content'), t('Pornography and erotic sites'), 'ban', 'block_adult'],
  gambling: [t('Gambling'), t('Casinos, betting and lotteries'), 'dice', 'block_gambling'],
  dating: [t('Dating'), t('Dating sites and apps'), 'heart', 'block_dating'],
  drugs: [t('Drugs and alcohol'), t('Shops and sites that promote drugs, alcohol or tobacco'), 'wine', 'block_drugs'],
  violence: [t('Violence and extremism'), t('Shocking content, extremism, sites that endanger children'), 'flame', 'block_violence'],
  social: [t('Social networks'), t('Instagram, TikTok, Facebook, VK and others'), 'users', 'block_social_media'],
  gaming: [t('Online games'), t('Roblox, Steam, Fortnite and others'), 'game', 'block_gaming'],
  video: [t('Video and streaming'), t('YouTube, Netflix, Twitch and others'), 'tv', 'block_video'],
  bypass: [t('Ways around the filter'), t('VPN, proxies and foreign encrypted DNS servers'), 'lock', 'block_bypass'],
};

export const categoryName = (id) => categories[id]?.[0] || id;

export const serviceGroups = {
  social_network: t('Social networks'), messenger: t('Messengers'), streaming: t('Video and music'), gaming: t('Games'),
  ai: t('Artificial intelligence'), shopping: t('Shopping'), dating: t('Dating'), gambling: t('Gambling'),
  hosting: t('File sharing and hosting'), software: t('Software and stores'), privacy: t('VPN and privacy'), cdn: t('Content delivery'),
};

export const protocols = { udp: 'DNS (UDP)', tcp: 'DNS (TCP)', doh: 'DNS-over-HTTPS', dot: 'DNS-over-TLS' };

// explain says in a few words why a query got its result
export function explain(e) {
  if (!e.reason) return '';
  if (e.reason === 'service') return e.list_name || e.service;
  if (e.reason === 'parental') return e.category ? categoryName(e.category) : reasonName(e.reason);
  if (e.reason === 'blocklist' || e.reason === 'allowlist' || e.reason === 'list_allow') return e.list_name || reasonName(e.reason);
  return reasonName(e.reason);
}

// ruleLabel names the "rule" of a result: sometimes it is just an address
export const ruleLabel = (e) => (e.reason === 'rebinding' ? t('Address') : t('Rule'));

// hiddenLabel names what a harmless domain leads to: another name or an address
export const hiddenLabel = (target) => (/^[\d.]+$|:/.test(target) ? t('Address') : t('Hidden behind'));

// serviceIcon draws the logo of a service (inline SVG sent by the server) in
// the current text colour
export function serviceIcon(svg) {
  if (!svg) return h('span', { class: 'glyph-none' }, icon('globe'));
  const data = /^data:/.test(svg) ? svg : `data:image/svg+xml,${encodeURIComponent(svg)}`;
  return h('span', { class: 'glyph', 'aria-hidden': 'true', style: { '--glyph': `url("${data}")` } });
}
