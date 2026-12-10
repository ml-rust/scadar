// Same-origin JSON calls carrying the session cookie.

/** Error of a refused call: HTTP status and the server's `error` text. */
export class ApiError extends Error {
  constructor(status, code) {
    super(code || `HTTP ${status}`);
    this.status = status;
    this.code = code;
  }
}

async function call(method, path, body) {
  const headers = { Accept: 'application/json' };
  const init = { method, headers, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const code = data && typeof data.error === 'string' ? data.error : '';
    throw new ApiError(res.status, code);
  }
  return data;
}

/** GET a JSON resource. */
export const getJson = (path) => call('GET', path);

/** POST a JSON body. */
export const postJson = (path, body) => call('POST', path, body);
