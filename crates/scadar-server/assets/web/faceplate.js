// Faceplate: a small non-modal panel for one tag opened from a graphic. It shows the tag's
// value with unit, quality, last change, and the alarm needing attention, with an
// Acknowledge button when the alarm is unacknowledged and the role may acknowledge.

import { ApiError, postJson } from './api.js';
import { alarmFor, alarmStateText, isUnacked, refreshNow } from './alarms.js';
import { byId, setText, show } from './dom.js';
import { qualityOf, tagByName, valueText } from './values.js';

let tag = '';
let session = null;
let opener = null;

/** Redraw the open faceplate from the latest values and alarms. */
export function refreshFaceplate() {
  if (!tag) return;
  const row = tagByName(tag);
  setText(byId('fp-tag'), tag);
  setText(byId('fp-value'), row && row.value !== null ? valueText(row) : 'No value yet');
  setText(byId('fp-quality'), row && row.quality !== null ? qualityOf(row)[0] : 'Unknown');
  const changed = row && typeof row.changedMs === 'number' ? new Date(row.changedMs).toLocaleString() : '';
  setText(byId('fp-time'), changed || 'Unknown');
  const alarm = alarmFor(tag);
  const alarmText = alarm ? `${alarm.priority.toUpperCase()}: ${alarmStateText(alarm.state)}. ${alarm.message}` : 'None';
  setText(byId('fp-alarm'), alarmText);
  show(byId('fp-ack'), Boolean(alarm && session?.can_ack && isUnacked(alarm)));
}

/** Open the faceplate of catalog tag `name`. */
export function openFaceplate(name) {
  opener = document.activeElement;
  tag = name;
  setText(byId('fp-error'), '');
  refreshFaceplate();
  const dialog = byId('faceplate');
  if (!dialog.open) dialog.show();
  byId('fp-close').focus();
}

/** Close the faceplate. */
export function closeFaceplate() {
  const dialog = byId('faceplate');
  if (dialog.open) dialog.close();
  tag = '';
}

async function ack() {
  setText(byId('fp-error'), '');
  try {
    await postJson('/api/control', { action: 'ack', tag });
  } catch (err) {
    const denied = err instanceof ApiError && err.status === 403;
    setText(byId('fp-error'), denied ? 'Your role does not allow this action.' : 'Acknowledge failed.');
  }
  refreshNow();
}

/** Wire the panel buttons once. */
export function initFaceplate() {
  byId('fp-ack').addEventListener('click', ack);
  byId('fp-close').addEventListener('click', closeFaceplate);
  byId('faceplate').addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeFaceplate();
  });
  byId('faceplate').addEventListener('close', () => {
    tag = '';
    if (opener && opener.isConnected) opener.focus();
    opener = null;
  });
}

/** Session whose role decides whether Acknowledge is offered. */
export function setFaceplateSession(who) {
  session = who;
}
