// Entry point: pick the sign-in or operator screens, switch tabs, and run the header.

import { ApiError, postJson, getJson } from './api.js';
import { alarmNotice, onAlarmChange, refreshNow, startAlarms, stopAlarms } from './alarms.js';
import { byId, setText, show } from './dom.js';
import { initFaceplate, refreshFaceplate, setFaceplateSession } from './faceplate.js';
import { startLive, stopLive } from './live.js';
import { applyGraphics, startGraphics, stopGraphics } from './mimic.js';
import { closeShelve, initShelve } from './shelve.js';
import { initSignIn, showSignIn } from './signin.js';
import { applyDeltas, initValues, startValues, stopValues } from './values.js';

const TABS = [
  ['tab-alarms', 'alarms'],
  ['tab-values', 'values'],
  ['tab-graphics', 'graphics'],
];
let current = 'tab-alarms';

/** Header state of the live feed: live, or reconnecting with the next retry delay. */
function setConn(live, retryMs) {
  const conn = byId('conn');
  const secs = Math.round(retryMs / 1000);
  setText(conn, live ? 'Live' : `Reconnecting (retry in ${secs} s)`);
  conn.className = live ? 'conn conn-live' : 'conn conn-down';
}

function selectTab(id, focus) {
  current = id;
  for (const [tab, panel] of TABS) {
    const on = tab === id;
    const button = byId(tab);
    button.setAttribute('aria-selected', String(on));
    button.tabIndex = on ? 0 : -1;
    show(byId(panel), on);
  }
  if (focus) byId(id).focus();
}

function onTabKey(event) {
  const at = TABS.findIndex(([tab]) => tab === current);
  let next = -1;
  if (event.key === 'ArrowRight') next = (at + 1) % TABS.length;
  else if (event.key === 'ArrowLeft') next = (at + TABS.length - 1) % TABS.length;
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = TABS.length - 1;
  if (next < 0) return;
  event.preventDefault();
  selectTab(TABS[next][0], true);
}

function signedOut() {
  stopLive();
  stopAlarms();
  stopValues();
  stopGraphics();
  setFaceplateSession(null);
  closeShelve();
  setText(byId('node'), '');
  setText(byId('who'), '');
  setText(byId('conn'), '');
  show(byId('bar'), false);
  show(byId('tabs'), false);
  for (const [, panel] of TABS) show(byId(panel), false);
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
  setText(byId('conn'), 'Connecting…');
  byId('conn').className = 'conn conn-down';
  show(byId('bar'), true);
  show(byId('tabs'), true);
  selectTab(current, false);
  startAlarms(session, signedOut);
  startValues(signedOut);
  setFaceplateSession(session);
  startGraphics(signedOut);
  startLive({ values: onValues, alarms: alarmNotice, state: setConn });
}

/** One live feed batch: the Values table first, then the graphic bound to it. */
function onValues(entries, receivedMs) {
  applyDeltas(entries, receivedMs);
  applyGraphics(entries);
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
initValues();
initFaceplate();
onAlarmChange(refreshFaceplate);
for (const [tab] of TABS) {
  byId(tab).addEventListener('click', () => selectTab(tab, false));
  byId(tab).addEventListener('keydown', onTabKey);
}
byId('signout').addEventListener('click', signOut);
enter();
