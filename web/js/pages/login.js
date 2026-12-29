// Sign-in
import { h, replace } from '../lib/dom.js';
import { api } from '../lib/api.js';
import { t } from '../lib/i18n.js';
import { busy, button, field, input, passwordInput, showFormError } from '../lib/ui.js';
import { gate } from '../lib/prefs.js';

export default function login(root, done) {
  const user = input({ name: 'username', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false' });
  const password = passwordInput({ name: 'password', autocomplete: 'current-password' });
  const fields = { username: field(t('User name'), user), password: field(t('Password'), password) };
  const submit = button({ label: t('Sign in'), kind: 'primary', type: 'submit', wide: true });

  const form = h('form', { class: 'card', novalidate: true }, h('div', { class: 'card-body stack' }, fields.username, fields.password, submit));
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    busy(submit, async () => {
      if (!user.value.trim()) { fields.username.setError(t('Enter your user name')); user.focus(); return; }
      try {
        await api.post('/auth/login', { username: user.value.trim(), password: password.input.value });
        await done();
      } catch (err) {
        password.input.select();
        showFormError(err, {}, fields.password);
      }
    });
  });

  replace(root, gate({ title: 'S.O.W.A Security', text: t('Sign in to manage the protection of your network') }, form,
    h('details', { class: 'forgot' }, h('summary', null, t('Forgot your password?')),
      h('p', null, t('Stop S.O.W.A Security and run this command in the folder of the program. Then start it again and create a new account here. All settings are kept.')),
      [['Windows', '.\\sowa-security.exe --reset-password'], ['Linux, macOS', 'sudo ./sowa-security --reset-password']].map(([system, command]) =>
        h('div', { class: 'command' }, h('span', { class: 'small muted' }, system), h('code', null, command))))));
  user.focus();
}
