// Server status shared by the frame and the pages. It is polled while the page
// is visible; subscribers are called after every update.
import { api } from './api.js';

const POLL = 5000;
const subscribers = new Set();
let timer = null;
let running = false;

export const state = { status: null, offline: false };

export function subscribe(fn) {
  subscribers.add(fn);
  if (state.status) fn(state);
  return () => subscribers.delete(fn);
}

function publish() {
  for (const fn of [...subscribers]) fn(state);
}

export async function refreshStatus() {
  try {
    state.status = await api.get('/status');
    state.offline = false;
  } catch (err) {
    if (err.code !== 'offline') throw err;
    state.offline = true;
  }
  publish();
  return state.status;
}

async function poll() {
  clearTimeout(timer);
  if (!running) return;
  if (!document.hidden) {
    try { await refreshStatus(); } catch { /* handled by the session listener */ }
  }
  if (running) timer = setTimeout(poll, POLL);
}

export function startPolling() {
  if (running) return;
  running = true;
  timer = setTimeout(poll, POLL);
}

export function stopPolling() {
  running = false;
  clearTimeout(timer);
  subscribers.clear();
}

document.addEventListener('visibilitychange', () => { if (!document.hidden && running) poll(); });

// setProtection changes the protection: { enabled } or { pause: minutes }
export async function setProtection(change) {
  const protection = await api.post('/protection', change);
  if (state.status) state.status.protection = protection;
  publish();
}
