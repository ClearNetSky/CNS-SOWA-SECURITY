// User interface components shared by all pages
import { h, replace, uid } from './dom.js';
import { icon } from './icons.js';
import { t } from './i18n.js';

// ------------------------------------------------------------------- Buttons

// button({ label, icon, kind, small, onClick }). While an async onClick is
// running the button shows a spinner and cannot be pressed again.
export function button({ label, icon: name, kind = '', small, wide, iconOnly, title, type = 'button', onClick, disabled, ...attrs }) {
  const el = h('button', {
    type, disabled, title: title || (iconOnly ? label : null), 'aria-label': iconOnly ? label : null,
    class: ['btn', kind, small && 'small', wide && 'wide', iconOnly && 'icon-only'].filter(Boolean).join(' '), ...attrs,
  }, name && icon(name), !iconOnly && h('span', null, label));
  if (onClick) el.addEventListener('click', (event) => busy(el, () => onClick(event)));
  return el;
}

// busy does the same for the button of a form. The button is not "disabled":
// it would lose the focus, and the page may disable it for another reason.
export async function busy(el, fn) {
  if (el.hasAttribute('aria-disabled')) return undefined;
  const result = attempt(fn);
  if (!(result instanceof Promise)) return result;
  const spinner = h('span', { class: 'spinner', 'aria-hidden': 'true' });
  const image = el.querySelector(':scope > svg');
  let timer;
  const show = () => {
    // Nothing is being done yet while a question waits for its answer
    if (!el.closest('dialog') && document.querySelector('dialog[open]')) timer = setTimeout(show, 150);
    else if (image) image.replaceWith(spinner);
    else el.prepend(spinner);
  };
  timer = setTimeout(show, 150);
  el.setAttribute('aria-disabled', 'true');
  try {
    return await result;
  } finally {
    clearTimeout(timer);
    el.removeAttribute('aria-disabled');
    if (spinner.isConnected) {
      if (image) spinner.replaceWith(image); else spinner.remove();
    }
  }
}

// attempt runs fn and reports failures as a message
export function attempt(fn) {
  try {
    const result = fn();
    return result instanceof Promise ? result.catch(report) : result;
  } catch (err) {
    return report(err);
  }
}

export function report(err) {
  if (err?.name === 'AbortError' || err?.code === 'unauthorized') return undefined;
  if (!err?.status && err?.code !== 'offline') console.error(err);
  toast(err?.message || String(err), 'bad');
  return undefined;
}

export function copyButton(value, { label = t('Copy'), small = true, iconOnly = true } = {}) {
  return button({
    label, icon: 'copy', small, iconOnly, kind: 'ghost',
    onClick: async () => {
      await copyText(typeof value === 'function' ? value() : value);
      toast(t('Copied'), 'ok');
    },
  });
}

async function copyText(text) {
  // The clipboard API needs HTTPS; the interface usually runs on plain HTTP
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = h('textarea', { readonly: true, style: { position: 'fixed', opacity: '0', 'font-size': '16px' }, value: text });
  (document.querySelector('dialog[open]') || document.body).append(area);
  area.select();
  area.setSelectionRange(0, text.length); // for the iPhone
  const done = document.execCommand('copy');
  area.remove();
  if (!done) throw new Error(t('This browser does not allow copying. Please select the text and copy it yourself.'));
}

// --------------------------------------------------------------- Form pieces

export function toggle({ checked, label, disabled, onChange }) {
  const box = h('input', { type: 'checkbox', role: 'switch', checked, disabled, 'aria-label': label });
  if (onChange) {
    box.addEventListener('change', async () => {
      const focused = document.activeElement === box;
      box.disabled = true;
      try {
        await onChange(box.checked);
      } catch (err) {
        box.checked = !box.checked; // the change was not accepted
        report(err);
      }
      box.disabled = false;
      // Keyboard users stay where they were, also when the page drew a new switch
      if (focused && document.activeElement === document.body) {
        (box.isConnected ? box : document.querySelector(`[role="switch"][aria-label="${CSS.escape(label)}"]`))?.focus({ preventScroll: true });
      }
    });
  }
  const el = h('span', { class: 'switch' }, box, h('span'));
  el.input = box;
  return el;
}

// setting is a row with a title, an explanation and a control
export function setting(title, text, control, { wrap } = {}) {
  return h('div', { class: 'setting' + (wrap ? ' wrap-s' : '') },
    h('div', { class: 'grow' }, h('div', { class: 'strong' }, title), text && h('p', null, text)),
    h('div', { class: 'control' }, control));
}

export function field(label, control, { hint, full } = {}) {
  const selector = 'input, select, textarea';
  const target = control.matches(selector) ? control : control.querySelector(selector);
  if (target && !target.id) target.id = uid('f');
  const id = target?.id;
  const error = h('span', { class: 'error', id: id && id + '-error', hidden: true, role: 'alert' });
  if (id) target.setAttribute('aria-describedby', id + '-error');
  const el = h('div', { class: 'field' + (full ? ' full' : '') }, h('label', { for: id }, label), control, error, hint && h('span', { class: 'hint' }, hint));
  el.input = target;
  el.setError = (message) => {
    error.textContent = message || '';
    error.hidden = !message;
    if (message) target?.setAttribute('aria-invalid', 'true'); else target?.removeAttribute('aria-invalid');
  };
  target?.addEventListener('input', () => el.setError(''));
  return el;
}

// showFormError puts a message of the server next to the matching field
export function showFormError(err, fields, fallback) {
  const target = fields[err.field] || fallback;
  const folded = () => target?.closest('details:not([open])');
  while (folded()) folded().open = true;
  // Nobody would see the message at a field that is hidden at the moment
  if (!target?.getClientRects().length || err.code === 'offline') return report(err);
  target.setError(err.message);
  target.input?.focus();
  return undefined;
}

export function input({ class: cls = '', ...props } = {}) {
  return h('input', { type: 'text', ...props, class: `input ${cls}` });
}

export function select(options, value, props) {
  return h('select', { ...props, class: 'select' },
    options.map(([v, label]) => h('option', { value: v, selected: String(v) === String(value) }, label)));
}

export function passwordInput(props) {
  const el = input({ type: 'password', ...props });
  const show = h('button', { type: 'button', class: 'btn ghost icon-only', 'aria-label': t('Show password') }, icon('eye'));
  show.addEventListener('click', () => {
    el.type = el.type === 'password' ? 'text' : 'password';
    replace(show, icon(el.type === 'password' ? 'eye' : 'eye-off'));
  });
  const box = h('div', { class: 'password' }, el, show);
  box.input = el;
  return box;
}

export function searchInput({ placeholder, value = '', onInput }) {
  const el = h('input', { type: 'search', class: 'input', placeholder, 'aria-label': placeholder, value, data: { search: '1' } });
  if (onInput) el.addEventListener('input', () => attempt(() => onInput(el.value.trim())));
  const box = h('div', { class: 'search' }, icon('search'), el);
  box.input = el;
  return box;
}

export function segmented(options, value, onChange, label) {
  const el = h('div', { class: 'segmented', role: 'group', 'aria-label': label });
  const buttons = options.map(([v, text]) => h('button', {
    type: 'button', 'aria-pressed': String(v === value),
    on: { click: () => { el.set(v); if (onChange) attempt(() => onChange(v)); } },
  }, text));
  el.append(...buttons);
  el.value = value;
  el.set = (v) => {
    el.value = v;
    buttons.forEach((b, i) => b.setAttribute('aria-pressed', String(options[i][0] === v)));
  };
  return el;
}

// tabs are links, so every tab has an address and works with "back"
export function tabs(items, current) {
  const el = h('nav', { class: 'tabs' }, items.map(([href, label, count]) =>
    h('a', { href, 'aria-current': href === current ? 'page' : null }, label, count != null && h('span', { class: 'count' }, count))));
  // On a phone not all tabs fit: start with the current one in the middle
  new ResizeObserver(() => {
    const a = el.querySelector('[aria-current]');
    if (a) el.scrollLeft = a.offsetLeft - el.offsetLeft - (el.clientWidth - a.offsetWidth) / 2;
  }).observe(el);
  return el;
}

export function tagsInput({ values = [], placeholder, label }) {
  const list = [...values];
  const entry = h('input', { type: 'text', placeholder, 'aria-label': label || placeholder, autocomplete: 'off', spellcheck: 'false' });
  const el = h('div', { class: 'tags' });
  const changed = () => { draw(); entry.focus(); el.dispatchEvent(new Event('change', { bubbles: true })); };
  const draw = () => {
    replace(el, list.map((value, i) => {
      const remove = h('button', { type: 'button', 'aria-label': t('Remove {name}', { name: value }) }, icon('x'));
      remove.addEventListener('click', () => { list.splice(i, 1); changed(); });
      return h('span', { class: 'tag' }, h('span', null, value), remove);
    }), entry);
  };
  const commit = () => {
    const parts = entry.value.split(/[\s,;]+/).filter(Boolean);
    entry.value = '';
    for (const part of parts) if (!list.includes(part)) list.push(part);
    if (parts.length) draw();
  };
  entry.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ',' || event.key === ' ') {
      if (!entry.value.trim()) return;
      event.preventDefault();
      commit();
      changed();
    } else if (event.key === 'Backspace' && !entry.value && list.length) {
      list.pop();
      changed();
    }
  });
  el.addEventListener('click', (event) => { if (event.target === el) entry.focus(); });
  draw();
  el.values = () => { commit(); return [...list]; };
  return el;
}

// ------------------------------------------------------------------ Surfaces

export function card({ title, text, actions, foot, flush, class: cls = '' }, ...body) {
  return h('section', { class: `card ${cls}` },
    title && h('div', { class: 'card-head' },
      h('div', null, h('h2', null, title), text && h('p', null, text)),
      actions && h('div', { class: 'actions' }, actions)),
    flush ? body : h('div', { class: 'card-body' }, body),
    foot && h('div', { class: 'card-foot' }, foot));
}

export const badge = (text, kind = '', name) => h('span', { class: `badge ${kind}` }, name && icon(name), text);

export const notice = (text, kind = '', name) =>
  h('div', { class: `notice ${kind}` }, icon(name || (kind === 'ok' ? 'ok' : kind ? 'warning' : 'info')), h('div', { class: 'grow' }, text));

export const empty = (name, title, text, action) =>
  h('div', { class: 'empty' }, icon(name), h('b', null, title), text && h('p', null, text), action);

export const skeleton = (height) => h('div', { class: 'skeleton', style: { height: `${height}px` } });

export const loading = (...heights) =>
  h('div', { class: 'stack', 'aria-busy': 'true' }, h('span', { class: 'sr-only' }, t('Loading…')), (heights.length ? heights : [120, 260]).map(skeleton));

// ------------------------------------------------------------------- Dialogs

function dialog(cls, { title, body, foot, onSubmit, onClose }) {
  const id = uid('dialog');
  const close = button({ label: t('Close'), icon: 'x', kind: 'ghost', small: true, iconOnly: true, onClick: () => el.close() });
  const content = [
    h('header', { class: 'modal-head' }, h('h2', { id }, title), close),
    h('div', { class: 'modal-body' }, body),
    foot && h('footer', { class: 'modal-foot' }, foot),
  ];
  const form = onSubmit && h('form', { novalidate: true }, content);
  form?.addEventListener('submit', (event) => {
    event.preventDefault();
    busy(form.querySelector('button[type="submit"]'), onSubmit);
  });
  const el = h('dialog', { class: cls, 'aria-labelledby': id }, form || content);
  // A click on the backdrop closes dialogs without a form, but only if it
  // also started there (text selection may end outside)
  let pressed = null;
  el.addEventListener('pointerdown', (event) => { pressed = event.target; });
  el.addEventListener('click', (event) => { if (!form && event.target === el && pressed === el) el.close(); });
  el.addEventListener('close', () => { el.remove(); onClose?.(); });
  document.body.append(el);
  el.showModal();
  el.querySelector('[autofocus], .modal-body input:not([type="checkbox"]):not([type="radio"]), .modal-body textarea')?.focus();
  return el;
}

export const modal = (options) => dialog('modal' + (options.wide ? ' wide' : ''), options);
export const drawer = (options) => dialog('drawer', options);

// confirmDialog resolves to true when the user agrees. body replaces the text
// when more than a paragraph is needed.
export function confirmDialog({ title, text, body, action, danger = true }) {
  return new Promise((resolve) => {
    let agreed = false;
    const el = modal({
      title,
      body: body || h('p', { class: 'soft' }, text),
      foot: [
        button({ label: t('Cancel'), autofocus: danger, onClick: () => el.close() }),
        button({ label: action, kind: danger ? 'danger solid' : 'primary', autofocus: !danger, onClick: () => { agreed = true; el.close(); } }),
      ],
      onClose: () => resolve(agreed),
    });
  });
}

// ---------------------------------------------------------------- Popup menu

let openMenu = null;

// menu shows actions below an element: [{ label, icon, onClick, danger }],
// '-' draws a line and strings are captions
export function menu(anchor, items) {
  const reopen = openMenu?.anchor === anchor;
  openMenu?.close();
  if (reopen) return;
  const el = h('div', { class: 'menu', role: 'menu' }, items.filter(Boolean).map((item) => {
    if (item === '-') return h('hr');
    if (typeof item === 'string') return h('p', null, item);
    return h('button', {
      type: 'button', role: 'menuitem', class: item.danger ? 'danger' : null,
      on: { click: () => { close(); attempt(item.onClick); } },
    }, item.icon && icon(item.icon), h('span', { class: 'grow' }, item.label), item.checked && icon('check'));
  }));
  const outside = (event) => { if (!el.contains(event.target) && !anchor.contains(event.target)) close(); };
  const keys = (event) => {
    const all = [...el.querySelectorAll('button')];
    const i = all.indexOf(document.activeElement);
    if (event.key === 'Escape') { event.stopPropagation(); event.preventDefault(); close(); anchor.focus(); }
    else if (event.key === 'ArrowDown') { event.preventDefault(); all[(i + 1) % all.length].focus(); }
    else if (event.key === 'ArrowUp') { event.preventDefault(); all[(i - 1 + all.length) % all.length].focus(); }
    else if (event.key === 'Tab') close();
  };
  const close = () => {
    el.remove();
    anchor.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    document.removeEventListener('keydown', keys, true);
    window.removeEventListener('resize', close);
    window.removeEventListener('scroll', close, true);
    openMenu = null;
  };
  (anchor.closest('dialog') || document.body).append(el);
  const a = anchor.getBoundingClientRect();
  const m = el.getBoundingClientRect();
  const below = a.bottom + 6 + m.height <= innerHeight || a.top < m.height;
  el.style.top = `${below ? a.bottom + 6 : a.top - m.height - 6}px`;
  el.style.left = `${Math.max(8, Math.min(a.right - m.width, innerWidth - m.width - 8))}px`;
  anchor.setAttribute('aria-expanded', 'true');
  openMenu = { anchor, close };
  document.addEventListener('pointerdown', outside, true);
  document.addEventListener('keydown', keys, true);
  window.addEventListener('resize', close);
  window.addEventListener('scroll', close, true);
  el.querySelector('button')?.focus({ preventScroll: true });
}

// -------------------------------------------------------------------- Toasts

let toastHost = null;

// toast shows a short message; action = { label, onClick } adds e.g. "Undo"
export function toast(message, kind = '', action) {
  if (!toastHost) toastHost = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite', popover: 'manual' });
  if (!toastHost.isConnected) document.body.append(toastHost);
  const image = icon({ ok: 'ok', bad: 'error', warn: 'warning' }[kind] || 'info');
  if (kind) image.classList.add(kind);
  const close = h('button', { type: 'button', 'aria-label': t('Close') }, icon('x'));
  const act = action ? h('button', { type: 'button', class: 'link' }, action.label) : null;
  const el = h('div', { class: 'toast' }, image, h('p', null, message), act, close);
  close.addEventListener('click', () => el.remove());
  act?.addEventListener('click', () => { el.remove(); attempt(action.onClick); });
  toastHost.append(el);
  while (toastHost.children.length > 4) toastHost.firstChild.remove();
  // Re-opening moves the messages above a dialog that was opened meanwhile
  if (toastHost.showPopover) {
    if (toastHost.matches(':popover-open')) toastHost.hidePopover();
    toastHost.showPopover();
  }
  setTimeout(() => el.remove(), kind === 'bad' ? 9000 : action ? 8000 : 4000);
}
