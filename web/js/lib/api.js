// Client for the JSON API. The session lives in an HttpOnly cookie; the extra
// header proves that a request comes from this page and not from another site.
import { t, tServer } from './i18n.js';

export class ApiError extends Error {
  constructor(status, body) {
    super(tServer(body?.error) || t('The server answered with an error ({status}).', { status }));
    this.status = status;
    this.code = body?.code || '';
    this.field = body?.field || '';
  }
}

const listeners = { unauthorized: null, setup: null };
export const onSession = (handlers) => Object.assign(listeners, handlers);

export async function request(method, path, body, { signal, raw } = {}) {
  let response;
  try {
    response = await fetch('/api' + path, {
      method, signal, credentials: 'same-origin', cache: 'no-store',
      headers: { 'X-SOWA-Request': '1', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw new ApiError(0, { error: t('No connection to S.O.W.A Security. Is the program running?'), code: 'offline' });
  }
  if (raw && response.ok) return response;
  let data = null;
  try { data = await response.json(); } catch { /* not JSON */ }
  if (response.ok) return data;
  if (response.status === 401 && data?.code === 'unauthorized') listeners.unauthorized?.();
  if (response.status === 403 && data?.code === 'setup_required') listeners.setup?.();
  throw new ApiError(response.status, data);
}

function query(params) {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== '' && value != null) q.set(key, value);
  }
  const s = q.toString();
  return s ? '?' + s : '';
}

export const api = {
  get: (path, params, opts) => request('GET', path + query(params), undefined, opts),
  post: (path, body = {}, opts) => request('POST', path, body, opts),
  put: (path, body, opts) => request('PUT', path, body, opts),
  del: (path, params) => request('DELETE', path + query(params)),
  url: (path, params) => '/api' + path + query(params),
};
