// Filters: blocklists, allowlists and the user's own rules
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tn, tServer } from '../lib/i18n.js';
import { attempt, badge, button, card, confirmDialog, drawer, empty, field, input, loading, menu, modal, notice, searchInput, select, setting, showFormError, tabs, toast, toggle } from '../lib/ui.js';
import { cleanDomain } from '../lib/punycode.js';
import * as fmt from '../lib/format.js';

const kinds = [
  ['ads', t('Advertising'), t('Banners, pop-ups and video ads')],
  ['privacy', t('Trackers'), t('Companies that follow you across web sites and apps')],
  ['security', t('Dangerous sites'), t('Malware, phishing, scam and stalkerware')],
  ['content', t('Unwanted content'), t('Adult content, gambling, extremism and similar')],
  ['other', t('Other lists'), t('Lists you added')],
];

// Names of the built-in lists are translated, all others stay as they are
const listName = (l) => (l.default ? t(l.name) : l.name);

export default async function filters(view) {
  const tab = view.path[0] === 'allow' || view.path[0] === 'rules' ? view.path[0] : 'block';
  const data = await api.get('/filtering', null, { signal: view.signal });
  const head = h('div');
  const active = (list) => list.filter((l) => l.enabled).length;
  let shown = '';
  // count shows the numbers of lists and rules next to the names of the tabs
  const count = (change) => {
    Object.assign(data, change);
    const numbers = [active(data.blocklists), active(data.allowlists), data.custom_rules];
    if (numbers.join() === shown) return;
    shown = numbers.join();
    replace(head, tabs([['#/filters', t('Blocklists')], ['#/filters/allow', t('Allowlists')], ['#/filters/rules', t('My rules')]].map((entry, i) => [...entry, numbers[i]]),
      tab === 'block' ? '#/filters' : `#/filters/${tab}`));
  };
  count();
  return h('div', null, head, tab === 'rules' ? await rulesTab(view, count) : listsTab(view, data, tab, count));
}

// ---------------------------------------------------------------- List pages

function listsTab(view, first, kind, count) {
  let data = first;
  let query = '';
  let watch = 0; // look for progress more often until this time

  const lists = () => (kind === 'allow' ? data.allowlists : data.blocklists);
  const host = h('div', { class: 'stack' });
  const summary = h('span', { class: 'muted small' });
  const update = button({ label: t('Update now'), icon: 'refresh', onClick: () => refresh() });

  async function reload() {
    data = await api.get('/filtering', null, { signal: view.signal });
    count(data);
    draw();
  }

  // change runs a modification and shows the result, also after errors
  async function change(fn) {
    watch = Date.now() + 20000;
    try { return await fn(); } finally { await reload().catch(() => {}); }
  }

  const refresh = (id) => change(async () => {
    const res = await api.post('/filtering/refresh', id ? { id } : {});
    if (res.started) toast(t('The lists are being updated in the background.'));
    else if (res.failed) toast([t('Some lists could not be updated.'), ...(res.errors || []).slice(0, 2).map(tServer)].join(' '), 'bad');
    else toast(res.updated ? tn(res.updated, '{n} list was updated|{n} lists were updated') : t('All lists are up to date'), 'ok');
  });

  function item(l) {
    const actions = button({ label: t('Actions for {name}', { name: listName(l) }), icon: 'more', kind: 'ghost', small: true, iconOnly: true, 'aria-haspopup': 'menu', onClick: () => menu(actions, [
      l.enabled && { label: t('Update'), icon: 'refresh', onClick: () => refresh(l.id) },
      l.type !== 'file' && { label: t('Open the list'), icon: 'external', onClick: () => window.open(l.url, '_blank', 'noopener') },
      { label: t('Edit'), icon: 'pencil', onClick: () => editList(l, change) },
      !l.default && '-',
      !l.default && { label: t('Delete'), icon: 'trash', danger: true, onClick: () => remove(l) },
    ]) });
    return h('li', null,
      toggle({ checked: l.enabled, label: listName(l), onChange: (enabled) => change(() => api.put(`/filtering/lists/${l.id}`, { enabled })) }),
      h('div', { class: 'grow' },
        h('div', { class: 'title break' }, listName(l)),
        h('div', { class: 'meta' },
          l.updating ? h('span', null, t('Updating…'))
            : l.loaded ? [h('span', null, fmt.rules(l.rules)), l.updated && h('span', { title: fmt.dateTime(l.updated) }, t('changed {ago}', { ago: fmt.ago(l.updated) }))]
              : l.enabled && !l.error ? h('span', null, t('Waiting for download…')) : !l.enabled && h('span', null, t('Turned off')),
          l.type === 'file' && h('span', null, t('local file'))),
        l.error && l.enabled && h('div', { class: 'small bad break' }, icon('warning'), ' ', l.loaded ? t('The last update failed, the saved copy is used.') : t('Download failed.'), ' ', tServer(l.error))),
      h('div', { class: 'actions' }, actions));
  }

  async function remove(l) {
    if (!await confirmDialog({ title: t('Delete this list?'), text: listName(l), action: t('Delete') })) return;
    await change(() => api.del(`/filtering/lists/${l.id}`));
    toast(t('The list was deleted'), 'ok');
  }

  function draw() {
    const all = lists();
    const match = (l) => !query || `${listName(l)} ${l.name} ${l.url}`.toLowerCase().includes(query);
    summary.hidden = update.hidden = !all.length;
    summary.textContent = [fmt.rules(all.reduce((sum, l) => sum + (l.enabled ? l.rules : 0), 0)), data.last_refresh && t('checked {ago}', { ago: fmt.ago(data.last_refresh) })].filter(Boolean).join(' · ');
    if (kind === 'allow') {
      const found = all.filter(match);
      replace(host, found.length ? card({ flush: true }, h('ul', { class: 'list' }, found.map(item)))
        : h('div', { class: 'card' }, query ? empty('search', t('Nothing found')) : empty('check', t('No allowlists'), t('Domains from an allowlist are never blocked. Most people do not need one: single exceptions are easier to add under “My rules” or directly in the query log.'))));
      return;
    }
    const sections = kinds.map(([id, name, text]) => {
      const members = all.filter((l) => (kinds.some(([k]) => k === l.category) ? l.category : 'other') === id);
      const found = members.filter(match);
      if (!found.length) return null;
      const on = members.filter((l) => l.enabled).length;
      const group = toggle({ checked: on > 0, label: name, onChange: (enabled) => change(() => api.put('/filtering/lists', { ids: members.map((l) => l.id), enabled })) });
      return h('section', { class: 'card' },
        h('div', { class: 'card-head group-head' }, h('div', null, h('h2', null, name), h('p', null, text)),
          h('div', { class: 'actions' }, h('span', { class: 'muted small num' }, t('{n} of {total}', { n: on, total: members.length })), members.length > 1 && group)),
        h('ul', { class: 'list' }, found.map(item)));
    }).filter(Boolean);
    replace(host, sections.length ? sections : h('div', { class: 'card' }, empty('search', t('Nothing found'))));
  }

  const add = button({ label: t('Add list'), icon: 'plus', kind: 'primary', 'aria-haspopup': kind === 'block' ? 'menu' : null, onClick: () => (kind === 'allow'
    ? addByAddress('allow', change)
    : menu(add, [
      { label: t('Choose from the catalog'), icon: 'book', onClick: () => catalog(change) },
      { label: t('Add by address'), icon: 'external', onClick: () => addByAddress('block', change) },
    ])) });

  const interval = select([[6, t('every 6 hours')], [12, t('every 12 hours')], [24, t('every day')], [72, t('every 3 days')], [168, t('every week')], [0, t('never')],
    ...([6, 12, 24, 72, 168, 0].includes(data.auto_update_interval) ? [] : [[data.auto_update_interval, t('every {n} hours', { n: data.auto_update_interval })]])],
  data.auto_update_interval, { on: { change: (e) => attempt(async () => { await api.put('/filtering/settings', { auto_update_interval: Number(e.target.value) }); toast(t('Saved'), 'ok'); }) } });

  const feeds = data.feeds.filter((f) => f.group === 'safebrowsing');
  const feedRules = feeds.reduce((sum, f) => sum + f.rules, 0);

  draw();
  view.every(3000, () => (data.updating || Date.now() < watch || lists().some((l) => l.updating) ? reload() : null));

  return h('div', { class: 'stack' },
    h('div', { class: 'toolbar', style: { 'margin-bottom': '0' } },
      searchInput({ placeholder: t('Search lists'), onInput: (v) => { query = v.toLowerCase(); draw(); } }), summary, update, add),
    host,
    kind === 'block' && card({ title: t('Automatic protection') }, h('div', null,
      setting(t('Safe Browsing'), [t('Blocks malware, phishing and scam sites with threat lists that are updated every day.'), feedRules > 0 && ` ${t('Currently {rules}.', { rules: fmt.rules(feedRules) })}`],
        toggle({ checked: data.safe_browsing, label: t('Safe Browsing'), onChange: (v) => change(() => api.put('/filtering/settings', { safe_browsing: v })) })),
      setting(t('Update lists automatically'), t('New threats appear every day, so frequent updates are recommended.'), interval, { wrap: true }))));
}

function editList(l, change) {
  const name = input({ value: l.name, maxlength: 120 });
  const url = input({ value: l.url, class: 'mono', disabled: l.default });
  const fields = { name: field(t('Name'), name), url: field(l.type === 'file' ? t('File on the server') : t('Address'), url, { hint: l.default ? t('The address of a built-in list cannot be changed.') : null }) };
  const el = modal({
    title: t('Edit list'), body: h('div', { class: 'stack' }, fields.name, fields.url),
    foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Save'), kind: 'primary', type: 'submit' })],
    onSubmit: async () => {
      try {
        await change(() => api.put(`/filtering/lists/${l.id}`, { name: name.value, ...(l.default ? {} : { url: url.value }) }));
        el.close();
      } catch (err) { showFormError(err, fields, fields.url); }
    },
  });
}

function addByAddress(kind, change) {
  const url = input({ class: 'mono', placeholder: 'https://example.com/filter.txt', inputmode: 'url', autocapitalize: 'none', spellcheck: 'false' });
  const name = input({ maxlength: 120, placeholder: t('Taken from the address if empty') });
  const fields = {
    url: field(t('Address'), url, { hint: t('AdGuard, Adblock Plus, hosts and plain domain lists are supported. A path to a file on the server works as well.') }),
    name: field(t('Name'), name),
  };
  const el = modal({
    title: kind === 'allow' ? t('Add allowlist') : t('Add blocklist'), body: h('div', { class: 'stack' }, fields.url, fields.name),
    foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Check and add'), kind: 'primary', type: 'submit' })],
    onSubmit: async () => {
      if (!url.value.trim()) { fields.url.setError(t('Enter an address')); url.focus(); return; }
      try {
        const res = await change(() => api.post('/filtering/lists', { kind, url: url.value, name: name.value }));
        el.close();
        toast(t('Added: {rules}', { rules: fmt.rules(res.rules) }), 'ok');
      } catch (err) { showFormError(err, fields, fields.url); }
    },
  });
}

// catalog offers well-known community lists
function catalog(change) {
  const groups = { recommended: t('Recommended'), general: t('Ads and trackers'), security: t('Security'), other: t('Special'), regional: t('Regional') };
  let group = 'recommended';
  let query = '';
  let entries = [];
  const host = h('div', null, loading(80, 80, 80));
  const chips = h('div', { class: 'chips', role: 'group', 'aria-label': t('Category') });

  const row = (e) => {
    const add = button({ label: t('Add'), icon: 'plus', small: true, onClick: async () => {
      const res = await change(() => api.post('/filtering/lists', { kind: 'block', name: e.name, url: e.url }));
      e.added = true;
      toast(t('Added: {rules}', { rules: fmt.rules(res.rules) }), 'ok');
      draw();
    } });
    return h('li', null, h('div', { class: 'grow' },
      h('div', { class: 'row-wrap', style: { gap: '4px 8px' } }, h('span', { class: 'title' }, e.name),
        e.recommended && badge(t('Recommended'), 'accent'), e.problematic && badge(t('May break sites'), 'warn', 'warning')),
      h('p', { class: 'muted small' }, e.description, ' ', e.homepage && h('a', { href: e.homepage, target: '_blank', rel: 'noopener noreferrer' }, t('Learn more')))),
    h('div', { class: 'actions' }, e.added ? badge(t('Added'), 'ok', 'check') : add));
  };

  const draw = () => {
    replace(chips, Object.entries(groups).map(([id, name]) => h('button', { type: 'button', class: 'chip', 'aria-pressed': String(!query && id === group), on: { click: () => { group = id; query = ''; search.input.value = ''; draw(); } } }, name)));
    const found = entries.filter((e) => (query ? `${e.name} ${e.description}`.toLowerCase().includes(query) : group === 'recommended' ? e.recommended : e.category === group));
    replace(host, found.length ? h('ul', { class: 'list catalog' }, found.map(row)) : empty('search', t('Nothing found')));
  };
  const search = searchInput({ placeholder: t('Search the catalog'), onInput: (v) => { query = v.toLowerCase(); draw(); } });

  const el = drawer({
    title: t('Catalog of filter lists'),
    body: h('div', { class: 'stack' }, notice(t('More lists do not mean better protection: two or three good ones are enough. The lists come from independent projects and are downloaded from their servers.')), search, chips, host),
  });
  el.classList.add('wide');
  attempt(async () => { entries = await api.get('/filtering/catalog'); draw(); });
}

// ----------------------------------------------------------------- Own rules

// merge returns a function that adds to a text what was changed on the server
// since the text was read, for example with a button in the query log
function merge(base, now) {
  const lines = (text) => text.split('\n').map((l) => l.trim());
  const before = new Set(lines(base));
  const after = new Set(now);
  const added = now.filter((l) => l && !before.has(l));
  if (!added.length && [...before].every((l) => !l || after.has(l))) return (text) => text;
  return (text) => {
    const kept = lines(text).filter((l) => !l || !before.has(l) || after.has(l));
    const known = new Set(kept);
    return [...kept, ...added.filter((l) => !known.has(l))].join('\n');
  };
}

async function rulesTab(view, count) {
  const { rules } = await api.get('/filtering/rules', null, { signal: view.signal });
  let saved = rules.join('\n');

  const editor = h('textarea', { class: 'textarea mono', rows: 16, spellcheck: 'false', autocapitalize: 'none', wrap: 'off', 'aria-label': t('My rules'), value: saved, placeholder: '||example.com^' });
  const state = h('span', { class: 'grow' });
  const problems = h('div');
  const save = button({ label: t('Save'), kind: 'primary', onClick: () => store(editor.value) });

  const draw = () => {
    const changed = editor.value !== saved;
    save.disabled = !changed;
    const number = editor.value.split('\n').filter((l) => /^\s*[^\s!#[]/.test(l)).length;
    state.textContent = changed ? t('There are unsaved changes') : fmt.rules(number);
    if (!changed) count({ custom_rules: number });
  };

  async function store(text) {
    const update = merge(saved, (await api.get('/filtering/rules')).rules);
    const res = await api.put('/filtering/rules', { rules: update(text).split('\n') });
    const typed = update(editor.value); // more may have been typed meanwhile
    if (editor.value !== typed) editor.value = typed;
    saved = update(text);
    draw();
    replace(problems, res.unsupported.length > 0 && notice(h('div', { class: 'stack-s' },
      h('b', null, tn(res.unsupported.length, '{n} line has no effect:|{n} lines have no effect:')),
      h('div', { class: 'mono small break' }, res.unsupported.slice(0, 10).map((l) => h('div', null, l))),
      h('span', { class: 'small' }, t('A DNS server only sees domain names. Rules that hide parts of a page or depend on addresses within a site work only in a browser extension.'))), 'warn'));
    toast(t('Rules saved'), 'ok');
  }

  editor.addEventListener('input', draw);
  editor.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') { event.preventDefault(); if (!save.disabled) save.click(); }
  });
  view.unsaved = () => editor.value !== saved;

  // Simple form for those who do not know the syntax
  const domain = input({ placeholder: 'example.com', class: 'mono', autocapitalize: 'none', spellcheck: 'false', 'aria-label': t('Domain') });
  const domainField = field(t('Block or allow a domain and everything below it'), domain);
  const quick = (action) => async () => {
    const name = cleanDomain(domain.value).replace(/^\*?\./, '').toLowerCase();
    if (!name) { domainField.setError(t('Enter a domain name')); domain.focus(); return; }
    if (editor.value !== saved) await store(editor.value);
    try {
      await api.post('/filtering/quick', { domain: name, action });
    } catch (err) { showFormError(err, {}, domainField); return; }
    saved = editor.value = (await api.get('/filtering/rules')).rules.join('\n');
    domain.value = '';
    draw();
    toast(action === 'block' ? t('{domain} is blocked now', { domain: name }) : t('{domain} is allowed now', { domain: name }), 'ok');
  };
  domain.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); block.click(); } });
  const block = button({ label: t('Block'), icon: 'ban', onClick: quick('block') });

  const example = (rule, text) => [h('dt', null, h('code', null, rule)), h('dd', null, text)];
  draw();
  return h('div', { class: 'stack' },
    card({}, h('div', { class: 'quick-rule' }, domainField, block, button({ label: t('Allow'), icon: 'check', onClick: quick('allow') }))),
    problems,
    card({ title: t('All rules'), text: t('One rule per line. Your rules win over all filter lists.'), foot: [state, h('a', { class: 'btn', href: '#/tools' }, icon('search'), t('Check a domain')), save] }, editor),
    card({ title: t('Examples') }, h('dl', { class: 'props wide' },
      example('||example.com^', t('blocks example.com and all its subdomains')),
      example('@@||example.com^', t('allows example.com and all its subdomains, even if a list blocks them')),
      example('|www.example.com^', t('blocks only www.example.com')),
      example('192.168.1.10 nas.home', t('answers with your own address')),
      example('203.0.113.7', t('blocks all sites at this address (or in a network: 203.0.113.0/24)')),
      example('/^ads?[0-9]*\\./', t('blocks all names that match a regular expression')),
      example('# …', t('a comment')))));
}
