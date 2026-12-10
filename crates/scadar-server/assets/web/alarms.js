// Alarm list from /api/alarms, sorted unacknowledged and high priority first. It is fetched
// again on each change notice from the live feed, and polled slowly as a fallback.

import { ApiError, getJson, postJson } from './api.js';
import { button, byId, el, setText, show } from './dom.js';
import { openShelve } from './shelve.js';

const POLL_MS = 15000;
const RETRY_MIN_MS = 5000;
const RETRY_MAX_MS = 30000;

const STATE_TEXT = {
  unack_active: 'Unacknowledged, active',
  unack_cleared: 'Unacknowledged, cleared',
  ack_active: 'Acknowledged, active',
  shelved: 'Shelved',
  out_of_service: 'Out of service',
  normal: 'Quality alarm',
};
const STATE_RANK = { unack_active: 0, unack_cleared: 1, ack_active: 2, normal: 3, shelved: 4, out_of_service: 5 };
const PRIORITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, advisory: 4 };

let session = null;
let onSignedOut = () => {};
let timer = 0;
let shown = '';
// Bumped by every poll, start, and stop: a reply to an older poll is dropped.
let pollSeq = 0;
// Delay before the next retry after a failed poll; reset by a success.
let retryMs = RETRY_MIN_MS;
// Revision of the list last shown, from /api/alarms; -1 before the first reply.
let shownRev = -1;
// Rows last shown, and who to tell when they change.
let latest = [];
let listener = () => {};

const unacked = (a) => a.state === 'unack_active' || a.state === 'unack_cleared';

function compare(a, b) {
  return (
    Number(unacked(b)) - Number(unacked(a)) ||
    (PRIORITY_RANK[a.priority] ?? 9) - (PRIORITY_RANK[b.priority] ?? 9) ||
    (STATE_RANK[a.state] ?? 9) - (STATE_RANK[b.state] ?? 9) ||
    (b.since_ms ?? 0) - (a.since_ms ?? 0) ||
    a.tag.localeCompare(b.tag)
  );
}

function timeText(ms) {
  return typeof ms === 'number' ? new Date(ms).toLocaleString() : '';
}

async function act(body, failure) {
  setText(byId('alarm-error'), '');
  try {
    await postJson('/api/control', body);
  } catch (err) {
    const denied = err instanceof ApiError && err.status === 403;
    setText(byId('alarm-error'), denied ? 'Your role does not allow this action.' : failure);
  }
  refreshNow();
}

function actions(alarm) {
  const cell = el('td', 'actions');
  const tag = alarm.tag;
  if (session.can_ack && unacked(alarm)) {
    cell.append(button('Acknowledge', 'ack', () => act({ action: 'ack', tag }, 'Acknowledge failed.')));
  }
  if (session.can_shelve && alarm.state === 'shelved') {
    cell.append(button('Unshelve', '', () => act({ action: 'unshelve', tag }, 'Unshelve failed.')));
  } else if (session.can_shelve && alarm.state !== 'out_of_service') {
    cell.append(button('Shelve', '', () => openShelve(tag)));
  }
  for (const b of cell.querySelectorAll('button')) b.dataset.key = `${tag}\n${b.textContent}`;
  return cell;
}

function row(alarm) {
  const tr = el('tr', `state-${alarm.state} prio-${alarm.priority}`);
  tr.append(el('td', 'time', timeText(alarm.since_ms)));
  const tagCell = el('th', 'tag', alarm.tag);
  tagCell.scope = 'row';
  tr.append(tagCell);
  tr.append(el('td', 'prio', alarm.priority));
  tr.append(el('td', 'state', STATE_TEXT[alarm.state] ?? alarm.state));
  let message = alarm.message;
  if (alarm.bypass_until_ms) message += ` (until ${timeText(alarm.bypass_until_ms)}: ${alarm.bypass_reason ?? ''})`;
  tr.append(el('td', 'msg', message));
  tr.append(actions(alarm));
  return tr;
}

function render(alarms) {
  const key = JSON.stringify(alarms);
  if (key === shown) return;
  shown = key;
  latest = alarms;
  const focused = document.activeElement?.dataset?.key;
  const body = byId('alarm-rows');
  body.replaceChildren(...alarms.sort(compare).map(row));
  const unackCount = alarms.filter(unacked).length;
  setText(byId('alarm-count'), `(${alarms.length} total, ${unackCount} unacknowledged)`);
  show(byId('alarm-empty'), alarms.length === 0);
  if (focused) {
    const again = [...body.querySelectorAll('button')].find((b) => b.dataset.key === focused);
    again?.focus();
  }
  listener();
}

/** Alarm row of `tag` needing attention, if any. */
export const alarmFor = (tag) => latest.find((a) => a.tag === tag);

/** Words for an alarm state. */
export const alarmStateText = (state) => STATE_TEXT[state] ?? state;

/** True when the alarm still awaits acknowledgement. */
export const isUnacked = unacked;

/** Run `fn()` after every change of the alarm list. */
export function onAlarmChange(fn) {
  listener = fn;
}

async function poll() {
  timer = 0;
  if (!session) return;
  const seq = ++pollSeq;
  let wait = POLL_MS;
  try {
    const reply = await getJson('/api/alarms');
    if (seq !== pollSeq) return;
    retryMs = RETRY_MIN_MS;
    if (Number.isFinite(reply.rev)) shownRev = reply.rev;
    render(Array.isArray(reply.alarms) ? reply.alarms : []);
  } catch (err) {
    if (seq !== pollSeq) return;
    if (err instanceof ApiError && err.status === 401) {
      onSignedOut();
      return;
    }
    wait = retryMs;
    retryMs = Math.min(retryMs * 2, RETRY_MAX_MS);
  }
  if (session && !timer) timer = setTimeout(poll, wait);
}

/** Poll now instead of at the next interval. */
export function refreshNow() {
  if (!session) return;
  clearTimeout(timer);
  timer = 0;
  poll();
}

/** Fetch the list now when the live feed announces a revision not yet shown. */
export function alarmNotice(rev) {
  if (rev !== shownRev) refreshNow();
}

/** Start the list for `who`; `out()` runs when the session is gone. */
export function startAlarms(who, out) {
  session = who;
  onSignedOut = out;
  pollSeq += 1;
  shown = '';
  shownRev = -1;
  retryMs = RETRY_MIN_MS;
  refreshNow();
}

/** Stop polling and clear the list. */
export function stopAlarms() {
  session = null;
  pollSeq += 1;
  clearTimeout(timer);
  timer = 0;
  shown = '';
  latest = [];
  byId('alarm-rows').replaceChildren();
  setText(byId('alarm-count'), '');
  setText(byId('alarm-error'), '');
  show(byId('alarm-empty'), false);
}
