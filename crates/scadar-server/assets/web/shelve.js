// Shelve dialog: duration and reason, sent as a `shelve` control request.

import { ApiError, postJson } from './api.js';
import { byId, setText } from './dom.js';

let target = null;
let after = () => {};

/** Close the dialog without shelving; safe when it is not open. */
export function closeShelve() {
  byId('shelve-dialog').close();
  target = null;
}

async function submit(event) {
  event.preventDefault();
  const reason = byId('shelve-reason').value.trim();
  const minutes = Number(byId('shelve-minutes').value);
  if (!reason) {
    setText(byId('shelve-error'), 'Enter a reason.');
    byId('shelve-reason').focus();
    return;
  }
  const tag = target;
  const send = byId('shelve-submit');
  send.disabled = true;
  try {
    await postJson('/api/control', {
      action: 'shelve',
      tag,
      reason,
      duration_ms: minutes * 60000,
    });
    closeShelve();
    after();
  } catch (err) {
    const denied = err instanceof ApiError && err.status === 403;
    setText(byId('shelve-error'), denied ? 'Your role cannot shelve alarms.' : 'Shelve failed.');
  } finally {
    send.disabled = false;
  }
}

/** Wire the dialog once; `done` runs after each successful shelve. */
export function initShelve(done) {
  after = done;
  byId('shelve-form').addEventListener('submit', submit);
  byId('shelve-cancel').addEventListener('click', closeShelve);
}

/** Ask for the duration and reason to shelve `tag`. */
export function openShelve(tag) {
  target = tag;
  setText(byId('shelve-tag'), tag);
  setText(byId('shelve-error'), '');
  byId('shelve-reason').value = '';
  byId('shelve-dialog').showModal();
  byId('shelve-reason').focus();
}
