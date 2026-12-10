// Sign-in screen: password, then a six-digit code when the server asks for one.

import { ApiError, getJson, postJson } from './api.js';
import { byId, setText, show } from './dom.js';

let onSuccess = () => {};

function fail(message) {
  setText(byId('signin-error'), message);
}

async function submit(event) {
  event.preventDefault();
  const user = byId('user').value.trim();
  const password = byId('password').value;
  const codeRow = byId('code-row');
  const code = byId('code').value.trim();
  if (!user || !password) {
    fail('Enter your username and password.');
    return;
  }
  if (!codeRow.hidden && !/^[0-9]{6}$/.test(code)) {
    fail('Enter the six-digit code.');
    byId('code').focus();
    return;
  }
  const body = { user, password };
  if (!codeRow.hidden) body.code = code;
  const send = byId('signin-submit');
  send.disabled = true;
  fail('');
  try {
    await postJson('/api/login', body);
    byId('signin-form').reset();
    show(codeRow, false);
    onSuccess();
  } catch (err) {
    if (err instanceof ApiError && err.code === 'mfa_required') {
      show(codeRow, true);
      fail('Enter the six-digit code from your authenticator app.');
      byId('code').focus();
    } else if (err instanceof ApiError && err.status === 429) {
      fail('Too many attempts. Try again later.');
    } else {
      fail('Sign-in failed. Check your details and try again.');
      byId('code').value = '';
    }
  } finally {
    send.disabled = false;
  }
}

/** Wire the form once; `done` runs after each successful sign-in. */
export function initSignIn(done) {
  onSuccess = done;
  byId('signin-form').addEventListener('submit', submit);
}

/** Show the sign-in screen, with the directory link when the node offers it. */
export async function showSignIn() {
  show(byId('signin'), true);
  byId('user').focus();
  try {
    const methods = await getJson('/api/auth/methods');
    show(byId('oidc-row'), methods.oidc === true);
  } catch {
    show(byId('oidc-row'), false);
  }
}
