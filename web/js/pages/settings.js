// Settings: data and privacy, web interface, account, backup, system
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api, request } from '../lib/api.js';
import { t, tn, tServer } from '../lib/i18n.js';
import { attempt, badge, button, busy, card, confirmDialog, copyButton, field, input, modal, notice, passwordInput, select, setting, showFormError, tabs, toast, toggle } from '../lib/ui.js';
import { strengthMeter } from './setup.js';
import * as fmt from '../lib/format.js';

const pages = { general, web, account, backup, system };

export default async function settings(view) {
  const tab = Object.hasOwn(pages, view.path[0] || '') ? view.path[0] : 'general';
  return h('div', null,
    tabs([['#/settings', t('Data and privacy')], ['#/settings/web', t('Web interface')], ['#/settings/account', t('Account')], ['#/settings/backup', t('Backup')], ['#/settings/system', t('System')]],
      tab === 'general' ? '#/settings' : `#/settings/${tab}`),
    await pages[tab](view));
}

const saved = () => toast(t('Saved'), 'ok');

// ---------------------------------------------------------- Data and privacy

async function general(view) {
  let s = await api.get('/settings', null, { signal: view.signal });
  // Only the change is sent, the server keeps the rest
  const put = async (section, change) => { s = await api.put('/settings', { [section]: change }); };
  const flag = (section, key, title, text, invert) => setting(title, text, toggle({ checked: invert ? !s[section][key] : s[section][key], label: title, onChange: (v) => put(section, { [key]: invert ? !v : v }) }));
  const choice = (section, key, title, text, options) => {
    const all = options.some(([v]) => v === s[section][key]) ? options : [...options, [s[section][key], fmt.number(s[section][key])]];
    return setting(title, text, select(all, s[section][key], { 'aria-label': title, on: { change: (e) => attempt(async () => { await put(section, { [key]: Number(e.target.value) }); saved(); }) } }), { wrap: true });
  };
  const clear = (title, text, path, done) => async () => {
    if (!await confirmDialog({ title, text, action: t('Delete') })) return;
    await api.post(path);
    toast(done, 'ok');
  };

  return h('div', { class: 'stack' },
    card({ title: t('Statistics'), text: t('Numbers for the dashboard: how many queries, what was blocked'), foot: [h('span', { class: 'grow' }), h('a', { class: 'btn small', href: api.url('/stats/export'), download: '' }, icon('download'), t('Download')),
      button({ label: t('Delete statistics'), icon: 'trash', kind: 'danger', small: true, onClick: clear(t('Delete the statistics?'), t('All numbers and the list of seen devices will be deleted.'), '/stats/reset', t('The statistics were deleted')) })] }, h('div', null,
      flag('stats', 'enabled', t('Collect statistics'), null),
      choice('stats', 'retention_days', t('Keep for'), t('Longer periods need a little more memory.'), [[1, t('24 hours')], [7, t('7 days')], [30, t('30 days')], [90, t('90 days')]]))),
    card({ title: t('Query log'), text: t('Every single query with device, time and result'), foot: [h('span', { class: 'grow' }),
      button({ label: t('Delete log'), icon: 'trash', kind: 'danger', small: true, onClick: clear(t('Clear the query log?'), t('All stored queries will be deleted. The statistics are kept.'), '/querylog/clear', t('The query log is empty now')) })] }, h('div', null,
      flag('querylog', 'enabled', t('Record queries'), t('Without the log it is harder to find out why a page does not work.')),
      flag('querylog', 'anonymize_client_ip', t('Anonymise devices'), t('Only a part of the address is stored, so nobody can see which device sent a query.')),
      choice('querylog', 'max_entries', t('Number of queries'), t('The oldest ones are removed first.'), [[1000, fmt.number(1000)], [10000, fmt.number(10000)], [50000, fmt.number(50000)], [100000, fmt.number(100000)], [500000, fmt.number(500000)]]))));
}

// ------------------------------------------------------------- Web interface

async function web(view) {
  const { web: w } = await api.get('/settings', null, { signal: view.signal });
  const bind = select([['0.0.0.0', t('all devices in the network')], ['127.0.0.1', t('this computer only')], ...(['', '0.0.0.0', '127.0.0.1'].includes(w.bind_host) ? [] : [[w.bind_host, w.bind_host]])], w.bind_host || '0.0.0.0');
  const port = input({ type: 'number', inputmode: 'numeric', min: 1, max: 65535, value: w.port });
  const cert = input({ class: 'mono', value: w.cert_file });
  const key = input({ class: 'mono', value: w.key_file });
  let tls = w.tls;
  const fields = { bind_host: field(t('Available for'), bind), port: field(t('Port'), port), cert_file: field(t('Certificate file'), cert), key_file: field(t('Key file'), key) };
  const files = h('div', { class: 'stack' }, h('div', { class: 'form-grid' }, fields.cert_file, fields.key_file),
    h('div', { class: 'row-wrap' }, button({ label: t('Create own certificate'), icon: 'key', small: true, onClick: async () => {
      const res = await api.post('/tls/self-signed');
      cert.value = res.cert;
      key.value = res.key;
      fields.cert_file.setError('');
      toast(t('The certificate was created. Press “Save” to use it.'), 'ok');
    } }), h('span', { class: 'muted small' }, t('With an own certificate the browser shows a warning that you have to confirm once.'))));
  files.hidden = !tls;
  const result = h('div', { role: 'status' });

  const save = button({ label: t('Save'), kind: 'primary', onClick: async () => {
    if (bind.value === '127.0.0.1' && !['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)
      && !await confirmDialog({ title: t('Lock out this device?'), text: t('Then the interface can only be opened on the computer with S.O.W.A Security, not on this device.'), action: t('Save') })) return;
    let res;
    try {
      res = await api.put('/settings/web', { bind_host: bind.value, port: Number(port.value), tls, cert_file: cert.value, key_file: key.value });
    } catch (err) { showFormError(err, fields, fields.port); return; }
    if (!res.restarting) { saved(); return; }
    const address = `${res.scheme}://${location.hostname}:${res.port}/`;
    replace(result, notice(h('span', null, t('The interface has moved to'), ' ', h('a', { href: address + location.hash }, address), '. ', t('You may have to sign in again.')), 'ok'));
    if (res.scheme === 'http' || location.protocol === 'https:') setTimeout(() => { location.href = address + location.hash; }, 2500);
  } });

  return card({ title: t('Address of the interface'), foot: [h('span', { class: 'grow' }), save] }, h('div', { class: 'stack' },
    h('div', { class: 'form-grid' }, fields.bind_host, fields.port),
    setting(t('Encrypted connection (HTTPS)'), t('Protects your password from others in the same network.'), toggle({ checked: tls, label: t('Encrypted connection (HTTPS)'), onChange: (v) => { tls = v; files.hidden = !v; } })),
    files, result));
}

// ------------------------------------------------------------------- Account

function device(agent) {
  const system = [[/iphone/i, 'iPhone'], [/ipad/i, 'iPad'], [/android/i, 'Android'], [/windows/i, 'Windows'], [/mac os/i, 'macOS'], [/linux/i, 'Linux']].find(([r]) => r.test(agent))?.[1];
  const browser = [[/edg\//i, 'Edge'], [/opr\//i, 'Opera'], [/yabrowser/i, t('Yandex Browser')], [/firefox/i, 'Firefox'], [/chrome/i, 'Chrome'], [/safari/i, 'Safari']].find(([r]) => r.test(agent))?.[1];
  return [browser, system].filter(Boolean).join(' · ') || agent.slice(0, 60) || t('Unknown device');
}

async function account(view) {
  const [s, first] = await Promise.all([api.get('/settings', null, { signal: view.signal }), api.get('/auth/sessions', null, { signal: view.signal })]);
  const sessions = h('div');
  const ttl = [[24, t('1 day')], [168, t('7 days')], [720, t('30 days')], [2160, t('90 days')], [8760, t('1 year')]];
  if (!ttl.some(([v]) => v === s.auth.session_ttl)) ttl.push([s.auth.session_ttl, fmt.duration(s.auth.session_ttl * 3600)]);

  const draw = (list) => replace(sessions, h('ul', { class: 'list' }, list.map((e) => h('li', null, h('span', { class: 'avatar' }, icon(/iphone|android/i.test(e.user_agent) ? 'phone' : 'laptop')),
    h('div', { class: 'grow' }, h('div', { class: 'title' }, device(e.user_agent), ' ', e.current && badge(t('this device'), 'ok')), h('div', { class: 'meta' }, h('span', { class: 'mono' }, e.ip), h('span', null, t('active {ago}', { ago: e.current ? t('just now') : fmt.ago(e.last_seen) })))),
    !e.current && button({ label: t('Sign out'), small: true, onClick: async () => { await api.del('/auth/sessions', { id: e.id }); draw(await api.get('/auth/sessions')); } })))),
  list.length > 1 && h('div', { class: 'card-foot' }, h('span', { class: 'grow' }), button({ label: t('Sign out all other devices'), icon: 'logout', small: true, onClick: async () => {
    const res = await api.del('/auth/sessions', { others: 1 });
    toast(tn(res.revoked, '{n} device was signed out|{n} devices were signed out'), 'ok');
    draw(await api.get('/auth/sessions'));
  } })));
  draw(first);

  return h('div', { class: 'stack' },
    card({ title: t('Administrator') }, h('div', null,
      setting(t('User name'), s.auth.username, button({ label: t('Change'), small: true, onClick: () => changeName(s.auth.username) })),
      setting(t('Password'), t('Changing it signs out all other devices.'), button({ label: t('Change'), small: true, onClick: changePassword })),
      setting(t('Stay signed in for'), null, select(ttl, s.auth.session_ttl, { 'aria-label': t('Stay signed in for'), on: { change: (e) => attempt(async () => { await api.put('/settings', { auth: { session_ttl: Number(e.target.value) } }); saved(); }) } })))),
    card({ title: t('Signed-in devices'), flush: true }, sessions));
}

function changePassword() {
  const current = passwordInput({ autocomplete: 'current-password' });
  const next = passwordInput({ autocomplete: 'new-password' });
  const fields = { current: field(t('Current password'), current), new: field(t('New password'), next) };
  const el = modal({
    title: t('Change password'), body: h('div', { class: 'stack' }, fields.current, fields.new, strengthMeter(next.input)),
    foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Change'), kind: 'primary', type: 'submit' })],
    onSubmit: async () => {
      try {
        await api.post('/auth/password', { current: current.input.value, new: next.input.value });
        el.close();
        toast(t('The password was changed'), 'ok');
      } catch (err) { showFormError(err, fields, fields.new); }
    },
  });
}

function changeName(old) {
  const name = input({ value: old, autocomplete: 'username', autocapitalize: 'none' });
  const password = passwordInput({ autocomplete: 'current-password' });
  const fields = { username: field(t('New user name'), name), password: field(t('Password'), password) };
  const el = modal({
    title: t('Change user name'), body: h('div', { class: 'stack' }, fields.username, fields.password),
    foot: [button({ label: t('Cancel'), onClick: () => el.close() }), button({ label: t('Change'), kind: 'primary', type: 'submit' })],
    onSubmit: async () => {
      try {
        await api.post('/auth/username', { username: name.value.trim(), password: password.input.value });
        location.reload();
      } catch (err) { showFormError(err, fields, fields.password); }
    },
  });
}

// -------------------------------------------------------------------- Backup

async function backup() {
  const file = h('input', { type: 'file', accept: '.json,application/json', class: 'sr-only', tabindex: '-1' });
  const choose = button({ label: t('Choose file…'), icon: 'upload', onClick: () => file.click() });
  file.addEventListener('change', () => {
    const [chosen] = file.files;
    file.value = '';
    if (!chosen) return;
    busy(choose, async () => {
      const text = await chosen.text();
      if (!await confirmDialog({ title: t('Restore this backup?'), text: t('“{name}” replaces all current settings, lists, rules and devices. Your account and the address of this interface stay as they are.', { name: chosen.name }), action: t('Restore') })) return;
      const res = await request('POST', '/config/restore', text);
      toast([t('The backup was restored.'), ...res.warnings.map(tServer)].join(' '), res.warnings.length ? 'warn' : 'ok');
    });
  });
  return h('div', { class: 'stack' },
    card({ title: t('Save settings') }, h('div', { class: 'row-wrap between' }, h('p', { class: 'soft grow' }, t('The file contains all settings, lists, rules and devices, but not your password. Keep it in a safe place.')),
      h('a', { class: 'btn primary', href: api.url('/config/backup'), download: '' }, icon('download'), t('Download backup')))),
    card({ title: t('Restore settings') }, h('div', { class: 'row-wrap between' }, h('p', { class: 'soft grow' }, t('Backups of older versions and the file config.json can be used as well.')), file, choose)));
}

// -------------------------------------------------------------------- System

// toService lets the service go on. The program in the window ends, so there is
// no answer for some seconds.
async function toService() {
  await api.post('/system/service');
  toast(t('The service takes over. This takes a few seconds.'), 'ok');
  for (const end = Date.now() + 90000; Date.now() < end;) {
    await new Promise((resolve) => { setTimeout(resolve, 1000); });
    const status = await api.get('/status').catch(() => null); // no answer yet
    if (status && !status.install) { location.reload(); return; }
  }
  throw new Error(t('The service does not answer. Start the program again and look into its log.'));
}

async function system(view) {
  const [info, s] = await Promise.all([api.get('/system/info', null, { signal: view.signal }), api.get('/settings', null, { signal: view.signal })]);
  const update = h('div', { role: 'status' });
  const drawUpdate = (u) => replace(update,
    u.available ? notice(h('div', { class: 'row-wrap between' }, h('span', { class: 'grow' }, h('b', null, t('Version {v} is available.', { v: u.latest })), ' ', u.published && t('Published {ago}', { ago: fmt.ago(u.published) })), h('a', { class: 'btn small primary', href: u.url, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), t('Download')),
      h('span', { class: 'small' }, t('Stop the program (a service with “service stop”), replace its file with the new one and start it again. All settings are kept.'))), 'ok')
      : u.error ? notice(tServer(u.error), 'warn') : u.checked ? notice(t('You are using the latest version.'), 'ok') : null);
  const check = button({ label: t('Check now'), icon: 'refresh', small: true, onClick: async () => drawUpdate(await api.get('/system/update', { force: 1 })) });
  if (s.system.check_updates) api.get('/system/update', null, { signal: view.signal }).then(drawUpdate, () => {});

  const lines = h('pre', { class: 'console', tabindex: '0', 'aria-label': t('Program log') });
  const path = h('span', { class: 'grow mono break' });
  const loadLog = async () => {
    const log = await api.get('/system/log', { lines: 300 }, { signal: view.signal });
    const end = lines.scrollHeight - lines.scrollTop - lines.clientHeight < 30;
    lines.textContent = log.lines.join('\n') || t('The log is empty.');
    path.textContent = log.path;
    if (end) lines.scrollTop = lines.scrollHeight;
  };
  await loadLog();
  requestAnimationFrame(() => requestAnimationFrame(() => { lines.scrollTop = lines.scrollHeight; }));

  const put = (change) => api.put('/settings', { system: change });
  const names = { windows: 'Windows', linux: 'Linux', darwin: 'macOS', freebsd: 'FreeBSD' };
  return h('div', { class: 'stack' },
    card({ title: 'S.O.W.A Security', actions: check }, h('div', { class: 'stack' }, update, h('dl', { class: 'props' }, [
      [t('Version'), info.version], [t('Computer'), `${info.hostname} · ${names[info.os] || info.os} (${info.arch})`], [t('Running for'), fmt.duration(info.uptime)],
      [t('Start'), info.install ? t('in a window') : t('in the background, as a service')],
      [t('Memory'), fmt.megabytes(info.sys_mb)], [t('Settings file'), h('code', null, info.config_path)],
    ].map(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
    info.install && notice(h('div', { class: 'stack-s' },
      h('span', null, info.os === 'windows' ? t('The protection ends when the window is closed. As a service the program needs no window and starts together with the computer.')
        : t('The protection ends together with the terminal. As a service the program goes on in the background and starts together with the computer.')),
      info.handover && h('div', { class: 'row-wrap' }, button({ label: t('Install as a service'), icon: 'play', small: true, kind: 'primary', onClick: toService }),
        h('span', { class: 'small soft' }, t('Windows asks for permission. Then the window closes by itself.'))),
      h('span', { class: 'small soft' }, info.os !== 'windows' ? t('Enter this in the folder of the program:') : info.handover ? t('Or open a terminal with administrator rights in the folder of the program and enter:') : t('Open a terminal with administrator rights in the folder of the program and enter:')),
      h('pre', { class: 'console' }, info.install))),
    setting(t('Look for new versions'), t('Once a day a request goes to github.com. No data about you is sent.'), toggle({ checked: s.system.check_updates, label: t('Look for new versions'), onChange: (v) => put({ check_updates: v }) })))),
    card({ title: t('Program log'), text: t('Helps to find problems'), actions: [button({ label: t('Refresh'), icon: 'refresh', small: true, onClick: loadLog }), copyButton(() => lines.textContent)], foot: path }, h('div', { class: 'stack' },
      setting(t('Detailed log'), t('Records every query. Turn it on only while you look for a problem.'), toggle({ checked: s.system.verbose_log, label: t('Detailed log'), onChange: (v) => put({ verbose_log: v }) })), lines)),
    card({ title: t('About') }, h('p', { class: 'soft' }, t('S.O.W.A Security is a free project of Clear Net Sky. Community lists come from AdGuard, HaGeZi and others, the icons from Lucide.'), ' ',
      h('a', { href: 'https://github.com/ClearNetSky/CNS-SOWA-SECURITY', target: '_blank', rel: 'noopener noreferrer' }, 'GitHub'))));
}
