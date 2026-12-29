// DNS rewrites: own answers for domain names
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t } from '../lib/i18n.js';
import { button, card, confirmDialog, empty, field, input, modal, searchInput, showFormError, toast, toggle } from '../lib/ui.js';
import * as fmt from '../lib/format.js';

const readable = (name) => fmt.domain(name, true);

export default async function rewrites(view) {
  let list = await api.get('/rewrites', null, { signal: view.signal });
  let query = '';
  const host = h('div');
  const reload = async () => { list = await api.get('/rewrites', null, { signal: view.signal }); draw(); };

  const row = (r) => h('tr', null,
    h('td', null, toggle({ checked: !r.disabled, label: readable(r.domain), onChange: async (on) => { const { disabled, ...rest } = r; await api.put(`/rewrites/${r.id}`, { ...rest, disabled: !on }); await reload(); } })),
    h('td', { class: 'mono break' + (r.disabled ? ' muted' : '') }, readable(r.domain)),
    h('td', { class: 'mono break' + (r.disabled ? ' muted' : '') }, h('span', { class: 'muted' }, icon('arrow-right'), ' '), readable(r.answer)),
    h('td', null, h('div', { class: 'actions' },
      button({ label: t('Edit'), icon: 'pencil', kind: 'ghost', small: true, iconOnly: true, onClick: () => edit(r, reload) }),
      button({ label: t('Delete'), icon: 'trash', kind: 'ghost', small: true, iconOnly: true, onClick: () => remove(r) }))));

  async function remove(r) {
    if (!await confirmDialog({ title: t('Delete this rewrite?'), text: `${readable(r.domain)} → ${readable(r.answer)}`, action: t('Delete') })) return;
    await api.del(`/rewrites/${r.id}`);
    await reload();
    toast(t('The rewrite was deleted'), 'ok');
  }

  function draw() {
    const found = list.filter((r) => `${r.domain} ${r.answer} ${readable(r.domain)} ${readable(r.answer)}`.toLowerCase().includes(query));
    replace(host, !list.length
      ? empty('swap', t('No DNS rewrites'), t('Give the devices of your home easy names, for example nas.home instead of 192.168.1.10, or send a domain to another address.'),
        button({ label: t('Add rewrite'), icon: 'plus', kind: 'primary', onClick: () => edit(null, reload) }))
      : found.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', null, h('tr', null, h('th', null, h('span', { class: 'sr-only' }, t('Active'))), h('th', null, t('Domain')), h('th', null, t('Answer')), h('th', null, h('span', { class: 'sr-only' }, t('Actions'))))),
        h('tbody', null, found.map(row)))) : empty('search', t('Nothing found')));
  }

  draw();
  return h('div', null,
    h('div', { class: 'toolbar' }, searchInput({ placeholder: t('Search rewrites'), onInput: (v) => { query = v.toLowerCase(); draw(); } }),
      button({ label: t('Add rewrite'), icon: 'plus', kind: 'primary', onClick: () => edit(null, reload) })),
    card({ flush: true }, host));
}

function edit(r, reload) {
  const domain = input({ class: 'mono', value: readable(r?.domain) || '', placeholder: 'nas.home', autocapitalize: 'none', spellcheck: 'false' });
  const answer = input({ class: 'mono', value: readable(r?.answer) || '', placeholder: '192.168.1.10', autocapitalize: 'none', spellcheck: 'false' });
  const fields = {
    domain: field(t('Domain'), domain, { hint: t('*.example.com applies to all subdomains') }),
    answer: field(t('Answer'), answer, { hint: t('IPv4 or IPv6 address, or another domain. For several addresses add one rewrite each.') }),
  };
  const el = modal({
    title: r ? t('Edit rewrite') : t('Add rewrite'), body: h('div', { class: 'stack' }, fields.domain, fields.answer),
    foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Save'), kind: 'primary', type: 'submit' })],
    onSubmit: async () => {
      const body = { domain: domain.value.trim(), answer: answer.value.trim(), disabled: r?.disabled || false };
      try {
        await (r ? api.put(`/rewrites/${r.id}`, body) : api.post('/rewrites', body));
        el.close();
        await reload();
        toast(t('Saved'), 'ok');
      } catch (err) { showFormError(err, fields, fields.domain); }
    },
  });
}
