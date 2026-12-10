// Entry point: pick the sign-in or alarm screen and run the header.

import { ApiError, postJson, getJson } from './api.js';
import { refreshNow, startAlarms, stopAlarms } from './alarms.js';
import { byId, setText, show } from './dom.js';
import { closeShelve, initShelve } from './shelve.js';
import { initSignIn, showSignIn } from './signin.js';

function setConn(live) {
  const conn = byId('conn');
  setText(conn, live ? 'Live' : 'Reconnecting…');
  conn.className = live ? 'conn conn-live' : 'conn conn-down';
}

function signedOut() {
  stopAlarms();
  closeShelve();
  setText(byId('node'), '');
  setText(byId('who'), '');
  setText(byId('conn'), '');
  show(byId('bar'), false);
  show(byId('alarms'), false);
  showSignIn();
}

const RETRY_MIN_MS = 5000;
const RETRY_MAX_MS = 30000;
let enterRetryMs = RETRY_MIN_MS;
let enterTimer = 0;

async function enter() {
  clearTimeout(enterTimer);
  enterTimer = 0;
  let session;
  try {
    session = await getJson('/api/session');
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      signedOut();
      return;
    }
    // The node is unreachable or failing: keep the screen and try again, backing off.
    show(byId('signin'), false);
    show(byId('bar'), true);
    setText(byId('conn'), 'Cannot reach the node — retrying');
    byId('conn').className = 'conn conn-down';
    enterTimer = setTimeout(enter, enterRetryMs);
    enterRetryMs = Math.min(enterRetryMs * 2, RETRY_MAX_MS);
    return;
  }
  enterRetryMs = RETRY_MIN_MS;
  show(byId('signin'), false);
  setText(byId('node'), session.node || '-');
  setText(byId('who'), `${session.user} (${session.role})`);
  show(byId('bar'), true);
  show(byId('alarms'), true);
  startAlarms(session, setConn, signedOut);
}

async function signOut() {
  try {
    await postJson('/api/logout', {});
  } catch {
    // The session ends on this screen either way.
  }
  signedOut();
}

initSignIn(enter);
initShelve(refreshNow);
byId('signout').addEventListener('click', signOut);
enter();
