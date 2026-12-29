// Setup assistant: account → protection level → connecting devices
import { h, replace } from '../lib/dom.js';
import { icon } from '../lib/icons.js';
import { api } from '../lib/api.js';
import { t, tServer } from '../lib/i18n.js';
import { busy, button, field, input, notice, passwordInput, setting, showFormError, toggle } from '../lib/ui.js';
import { gate, hide } from '../lib/prefs.js';
import { addressList, deviceCheck, routerSteps } from './connect.js';

const steps = (done) => h('div', { class: 'steps', role: 'img', 'aria-label': t('Step {n} of {total}', { n: done, total: 3 }) },
  [1, 2, 3].map((n) => h('i', { class: n <= done ? 'done' : null })));

// strength rates a password from 0 to 3
export function strength(password) {
  if (password.length < 8) return 0;
  const kinds = [/[a-zа-я]/, /[A-ZА-Я]/, /\d/, /[^\p{L}\d]/u].filter((r) => r.test(password)).length;
  if (new Set(password).size < 5) return 1;
  return password.length >= 14 || (password.length >= 10 && kinds >= 3) ? 3 : password.length >= 10 || kinds >= 3 ? 2 : 1;
}

export function strengthMeter(source) {
  const bar = h('i');
  const text = h('span', { class: 'hint' }, t('At least 8 characters. A short sentence is easy to remember and hard to guess.'));
  source.addEventListener('input', () => {
    const level = strength(source.value);
    bar.style.width = source.value ? `${[12, 34, 67, 100][level]}%` : '0';
    bar.className = ['', '', 'mid', 'good'][level];
    text.textContent = source.value ? [t('Too short'), t('Weak'), t('Good'), t('Strong')][level] : t('At least 8 characters. A short sentence is easy to remember and hard to guess.');
  });
  return h('div', { class: 'stack-s' }, h('div', { class: 'strength' }, bar), text);
}

export default function setup(root, done) {
  const show = (step, title, text, ...body) => {
    replace(root, gate({ title, text, wide: true }, steps(step), body));
    scrollTo(0, 0);
    root.querySelector('input')?.focus();
  };

  // 1. Administrator account
  const account = () => {
    const user = input({ name: 'username', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', value: 'admin' });
    const password = passwordInput({ name: 'password', autocomplete: 'new-password' });
    const fields = { username: field(t('User name'), user), password: field(t('Password'), password) };
    const submit = button({ label: t('Continue'), icon: 'arrow-right', kind: 'primary', type: 'submit' });
    const form = h('form', { class: 'card', novalidate: true },
      h('div', { class: 'card-body stack' },
        h('div', null, h('h2', null, t('Create the administrator account')),
          h('p', { class: 'soft' }, t('It protects these settings from other people in your network.'))),
        fields.username, fields.password, strengthMeter(password.input)),
      h('div', { class: 'card-foot' }, h('span', { class: 'grow' }), submit));
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      busy(submit, async () => {
        try {
          await api.post('/auth/setup', { username: user.value.trim(), password: password.input.value });
          level();
        } catch (err) {
          if (err.code === 'already_configured') { await done(); return; }
          showFormError(err, fields, fields.password);
        }
      });
    });
    show(1, t('Welcome to S.O.W.A Security'), t('It blocks ads, trackers and dangerous sites for every device in your network.'), form);
    password.input.focus();
  };

  // 2. Protection level
  const level = () => {
    const choices = [
      ['basic', t('Ads and threats'), t('Blocks advertising, trackers, malware, phishing and scam sites. Everything else stays available.')],
      ['strict', t('Clean internet'), t('Additionally blocks adult content, gambling, dating and extremism and turns on safe search.')],
      ['family', t('Family with children'), t('Additionally turns on family protection: strict safe search, YouTube in restricted mode and no ways around the filter.')],
    ];
    const community = toggle({ checked: true, label: t('Add the AdGuard DNS filter') });
    const submit = button({ label: t('Continue'), icon: 'arrow-right', kind: 'primary', type: 'submit' });
    const form = h('form', { class: 'card' },
      h('div', { class: 'card-body stack' },
        h('div', null, h('h2', null, t('What should be blocked?')), h('p', { class: 'soft' }, t('You can change every detail later, also for single devices.'))),
        h('div', { class: 'stack-s', role: 'radiogroup', 'aria-label': t('What should be blocked?') }, choices.map(([value, name, text], i) =>
          h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'level', value, checked: i === 0 }), h('span', null, h('b', null, name), h('p', null, text))))),
        setting(t('Add the AdGuard DNS filter'), t('A popular free list that is updated every day and noticeably improves ad blocking. It is downloaded from adguardteam.github.io.'), community)),
      h('div', { class: 'card-foot' }, h('span', { class: 'grow' }), submit));
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      busy(submit, async () => {
        await api.post('/setup/preset', { level: new FormData(form).get('level'), community: community.input.checked });
        if (!community.input.checked) hide('ads'); // the dashboard does not offer it once more
        await connect();
      });
    });
    show(2, t('Protection'), t('Choose what fits your home'), form);
  };

  // 3. Connecting devices
  const connect = async () => {
    const status = await api.get('/status');
    const finish = button({ label: t('Open the dashboard'), icon: 'arrow-right', kind: 'primary', onClick: () => { location.hash = '#/dashboard'; return done(); } });
    show(3, t('Almost done'), t('Devices are protected as soon as they use this DNS server'), h('div', { class: 'stack' },
      status.dns.error && notice(h('span', null, h('b', null, t('The DNS server is not working yet. ')), tServer(status.dns.error), ' ',
        t('You can change the port under “DNS server” in the settings.')), 'bad'),
      h('section', { class: 'card' }, h('div', { class: 'card-body stack' },
        h('div', null, h('h2', null, t('Address of the DNS server')), h('p', { class: 'soft' }, t('Enter it in your router, then all devices in the network are protected at once.'))),
        addressList(status), routerSteps(status))),
      deviceCheck(status),
      h('div', { class: 'row between' }, h('span', { class: 'muted small' }, icon('info'), ' ', t('Instructions for single devices are under “Connect devices”.')), finish)));
  };

  account();
}
