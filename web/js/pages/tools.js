// Tools: why is a domain blocked, DNS lookup and WHOIS
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tServer } from '../lib/i18n.js';
import { badge, busy, button, card, field, input, notice, select, showFormError, tabs } from '../lib/ui.js';
import { explain, hiddenLabel, noResult, reasonName, ruleLabel, statusBadge } from '../lib/names.js';
import { quickRule } from './log.js';
import { cleanDomain } from '../lib/punycode.js';
import * as fmt from '../lib/format.js';

const pages = { check, lookup, whois };

export default async function tools(view) {
  const tab = Object.hasOwn(pages, view.path[0] || '') ? view.path[0] : 'check';
  return h('div', null,
    tabs([['#/tools', t('Check a domain')], ['#/tools/lookup', t('DNS lookup')], ['#/tools/whois', t('Who owns it?')]], tab === 'check' ? '#/tools' : `#/tools/${tab}`),
    pages[tab](view));
}

// ask is a small form with one button and a place for the result
function ask(view, { label, action, extra = [], run }) {
  const domain = input({ class: 'mono', placeholder: 'example.com', autocapitalize: 'none', spellcheck: 'false', value: view.params.get('domain') || '', data: { search: '1' } });
  const main = field(label, domain);
  const submit = button({ label: action, icon: 'search', kind: 'primary', type: 'submit' });
  const result = h('div', { role: 'status' });
  const go = () => busy(submit, async () => {
    domain.value = cleanDomain(domain.value);
    if (!domain.value) { main.setError(t('Enter a domain name')); domain.focus(); return; }
    try {
      const content = await run(domain.value, go);
      if (!view.signal.aborted) replace(result, content);
    } catch (err) {
      replace(result);
      showFormError(err, {}, main);
    }
  });
  const form = h('form', { class: 'ask', novalidate: true, on: { submit: (event) => { event.preventDefault(); go(); } } }, main, extra, submit);
  if (domain.value) go();
  return h('div', { class: 'stack' }, card({}, form), result);
}

const verdict = (kind, image, title, text, ...more) => card({}, h('div', { class: 'verdict' },
  h('div', { class: `hero-mark ${kind}` }, icon(image)), h('div', { class: 'grow stack-s' }, h('h2', { class: 'break' }, title), text && h('p', { class: 'soft' }, text), more)));

const props = (rows) => h('dl', { class: 'props' }, rows.filter(([, v]) => v).map(([name, value]) => [h('dt', null, name), h('dd', null, value)]));

// ------------------------------------------------------------ Check a domain

function check(view) {
  const client = input({ class: 'mono', placeholder: t('all devices'), value: view.params.get('client') || '' });
  return ask(view, {
    label: t('Domain or address of a page'), action: t('Check'), extra: [field(t('For the device (address or ClientID)'), client)],
    run: async (domain, again) => {
      const r = await api.get('/filtering/check', { domain, client: client.value.trim() });
      const change = (action) => async () => { await quickRule(r.domain, action); again(); };
      const source = r.reason && explain(r);
      const names = { domain: fmt.domain(r.domain) };
      const hidden = r.action === 'block' && r.domain !== r.cname && (r.cname || r.reason === 'rebinding');
      const looks = {
        pass: ['', 'check', t('{domain} is not blocked', names), t('No rule matches this domain.')],
        allow: ['', 'check', t('{domain} is explicitly allowed', names), t('An exception wins over all filter lists.')],
        block: ['bad', 'ban', t('{domain} is blocked', names), hidden && t('No rule is about this name itself, but it leads to something that is blocked.')],
        rewrite: ['neutral', 'swap', t('{domain} is rewritten', names), null],
        safesearch: ['neutral', 'search', t('{domain} is switched to safe search', names), null],
      };
      const [kind, image, title, text] = looks[r.action];
      return h('div', { class: 'stack' },
        !r.protection && notice(t('Protection is off or paused at the moment, so nothing is blocked.'), 'warn'),
        verdict(kind, image, title, text,
          props([[t('Reason'), r.reason && reasonName(r.reason)], [t('Source'), source !== reasonName(r.reason) && source], [ruleLabel(r), r.rule && h('code', null, r.rule)],
            [r.action === 'block' ? hiddenLabel(r.cname) : t('Answer'), hidden || r.action !== 'block' ? r.cname || r.ips?.join(', ') : ''], [t('Device'), r.client_name]]),
          h('div', { class: 'row-wrap' }, r.reason === 'device' ? h('a', { class: 'btn small', href: '#/clients' }, icon('devices'), t('Devices')) // a rule does not help
            : r.action === 'block' ? button({ label: t('Allow'), icon: 'check', small: true, onClick: change('allow') })
            : r.action !== 'rewrite' && button({ label: t('Block'), icon: 'ban', small: true, onClick: change('block') }),
          h('a', { class: 'btn small', href: '#/log?' + new URLSearchParams({ search: r.domain }) }, icon('list'), t('Show in the query log')))));
    },
  });
}

// ----------------------------------------------------------------- DNS lookup

function lookup(view) {
  const type = select(['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'PTR', 'SRV', 'CAA', 'HTTPS'].map((v) => [v, v]), 'A');
  return ask(view, {
    label: t('Domain or IP address'), action: t('Look up'), extra: [field(t('Record type'), type)],
    run: async (name) => {
      const r = await api.get('/dns/lookup', { name, type: type.value });
      return card({ title: h('span', { class: 'break' }, `${fmt.domain(r.domain)} · ${r.type}`), actions: statusBadge(r.status) }, h('div', { class: 'stack' },
        r.answer?.length ? h('ul', { class: 'results' }, r.answer.map((a) => h('li', null, h('code', { class: 'break' }, a)))) : r.status !== 'blocked' && h('p', { class: 'muted break' }, r.error ? tServer(r.error) : r.type === 'PTR' ? t('No name is known for this address.') : noResult(r.rcode)),
        props([[t('Response code'), r.rcode], [t('DNS server'), r.cached ? t('from the cache') : r.upstream && h('code', null, r.upstream)], [t('Duration'), fmt.ms(r.elapsed_ms)], [t('Reason'), r.filter?.reason && explain(r.filter)]]),
        r.raw && h('details', null, h('summary', null, t('Complete answer')), h('pre', { class: 'console' }, r.raw))));
    },
  });
}

// ---------------------------------------------------------------------- WHOIS

function whois(view) {
  return ask(view, {
    label: t('Domain'), action: t('Look up'),
    run: async (domain) => {
      const r = await api.get('/tools/whois', { domain });
      if (!r.registered) return verdict('neutral', 'info', t('{domain} is not registered', { domain: fmt.domain(r.domain) }), t('Nobody owns this domain at the moment.'));
      const young = r.created && r.age_days < 90;
      return h('div', { class: 'stack' },
        verdict(young ? 'warn' : '', young ? 'warning' : 'globe', fmt.domain(r.domain),
          !r.created ? t('The registry does not publish when it was registered.')
            : young ? t('Registered only {ago}. Scam sites often use very young domains: be careful with passwords and payments.', { ago: fmt.ago(r.created) }) : t('Registered {ago}.', { ago: fmt.ago(r.created) }),
          props([[t('Registered on'), r.created && fmt.longDate(r.created)], [t('Changed on'), r.updated && fmt.longDate(r.updated)], [t('Valid until'), r.expires && fmt.longDate(r.expires)], [t('Registrar'), r.registrar],
            [t('Name servers'), r.nameservers.length > 0 && r.nameservers.map((n) => h('div', { class: 'mono' }, n.toLowerCase()))], ['DNSSEC', r.dnssec ? t('yes') : t('no')], [t('Status'), r.status.length > 0 && h('div', { class: 'chips tight' }, r.status.map((s) => badge(s)))]])),
        r.raw && card({}, h('details', null, h('summary', null, t('Complete answer')), h('pre', { class: 'console' }, r.raw))));
    },
  });
}
