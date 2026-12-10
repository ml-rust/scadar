// Live values: every catalog tag with its value, unit, quality, and last change time.
// Names and units come from /api/tags, the first values from /api/cvt, and changes from
// the live feed (live.js). Only the visible page of rows is in the DOM, and an update
// touches only the cells that changed.

import { ApiError, getJson } from './api.js';
import { byId, el, setText, show } from './dom.js';

const PAGE_SIZE = 500;
const FILTER_DELAY_MS = 150;
const RETRY_MS = 5000;

// Quality wire codes (scadar-core `Quality`): text shown and row class.
const QUALITY = [
  ['Good', 'q-good'],
  ['Uncertain', 'q-uncertain'],
  ['Bad: communication failure', 'q-bad'],
  ['Substituted', 'q-uncertain'],
  ['Bad: configuration error', 'q-bad'],
  ['Bad: sensor failure', 'q-bad'],
  ['Stale', 'q-stale'],
];
// Quality names in /api/cvt replies, by wire code.
const QUALITY_CODE = {
  Good: 0,
  Uncertain: 1,
  BadCommFailure: 2,
  Substituted: 3,
  ConfigError: 4,
  BadSensorFailure: 5,
  Stale: 6,
};

// id -> { id, name, unit, type, value, quality, changedMs, live, cells }
const rows = new Map();
// Catalog tag name -> id, from /api/tags.
const ids = new Map();
let order = [];
let shown = [];
let page = 0;
let filterText = '';
let filterTimer = 0;
let layoutTimer = 0;
let loadTimer = 0;
let running = false;
let onSignedOut = () => {};

function blankRow(id) {
  return { id, name: `#${id}`, unit: '', type: 'float', value: null, quality: null, changedMs: null, live: false, cells: null };
}

function rowFor(id) {
  let row = rows.get(id);
  if (!row) {
    row = blankRow(id);
    rows.set(id, row);
    scheduleLayout();
  }
  return row;
}

/** Value with unit as shown on screen; '' before the first value. */
export function valueText(row) {
  const v = row.value;
  if (v === null) return '';
  let text;
  if (row.type === 'bool') text = v !== 0 ? 'true' : 'false';
  else if (row.type === 'int') text = String(Math.round(v));
  else if (v !== 0 && (Math.abs(v) >= 1e6 || Math.abs(v) < 1e-3)) text = v.toPrecision(6);
  else text = v.toLocaleString(undefined, { maximumFractionDigits: 3 });
  return row.unit ? `${text} ${row.unit}` : text;
}

/** `[text, class]` of a row's quality. */
export function qualityOf(row) {
  return QUALITY[row.quality] ?? [row.quality === null ? '' : `Code ${row.quality}`, 'q-bad'];
}

function timeText(ms) {
  return typeof ms === 'number' ? new Date(ms).toLocaleString() : '';
}

function paint(row) {
  const c = row.cells;
  if (!c) return;
  const value = valueText(row);
  if (c.value.textContent !== value) c.value.textContent = value;
  const [text, cls] = qualityOf(row);
  if (c.quality.textContent !== text) c.quality.textContent = text;
  if (c.tr.className !== cls) c.tr.className = cls;
  const time = timeText(row.changedMs);
  if (c.time.textContent !== time) c.time.textContent = time;
}

function build(row) {
  const tr = el('tr');
  const name = el('th', 'tag', row.name);
  name.scope = 'row';
  const cells = { tr, value: el('td', 'value'), quality: el('td', 'quality'), time: el('td', 'time') };
  tr.append(name, cells.value, cells.quality, cells.time);
  row.cells = cells;
  paint(row);
  return tr;
}

function matches(row) {
  if (!filterText) return true;
  return row.name.toLowerCase().includes(filterText) || row.unit.toLowerCase().includes(filterText);
}

function render() {
  for (const row of shown) row.cells = null;
  const filtered = order.filter(matches);
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  page = Math.min(page, pages - 1);
  const start = page * PAGE_SIZE;
  shown = filtered.slice(start, start + PAGE_SIZE);
  byId('value-rows').replaceChildren(...shown.map(build));
  const total = order.length;
  setText(byId('value-count'), filterText ? `(${filtered.length} of ${total} tags)` : `(${total} tags)`);
  show(byId('value-empty'), filtered.length === 0);
  show(byId('value-pager'), pages > 1);
  setText(byId('value-page'), `Rows ${filtered.length ? start + 1 : 0}–${start + shown.length} of ${filtered.length}`);
  byId('value-prev').disabled = page === 0;
  byId('value-next').disabled = page >= pages - 1;
}

/** Re-sort and redraw the page soon; coalesces bursts of new tags. */
function scheduleLayout() {
  if (layoutTimer) return;
  layoutTimer = setTimeout(() => {
    layoutTimer = 0;
    order = [...rows.values()].sort((a, b) => a.name.localeCompare(b.name));
    if (running) render();
  }, 100);
}

function cvtValue(v) {
  if (!v || typeof v !== 'object') return null;
  if (typeof v.value === 'boolean') return v.value ? 1 : 0;
  return typeof v.value === 'number' ? v.value : null;
}

async function load() {
  loadTimer = 0;
  if (!running) return;
  try {
    const meta = await getJson('/api/tags');
    const cvt = await getJson('/api/cvt');
    if (!running) return;
    for (const t of Array.isArray(meta.tags) ? meta.tags : []) {
      const row = rowFor(t.id);
      row.name = t.name;
      ids.set(t.name, t.id);
      row.unit = t.unit ?? '';
      row.type = t.data_type ?? 'float';
    }
    for (const s of Array.isArray(cvt.samples) ? cvt.samples : []) {
      const row = rowFor(s.tag_id);
      // The live feed is newer than this snapshot once it has spoken for a tag.
      if (row.live) continue;
      row.value = cvtValue(s.value);
      row.quality = QUALITY_CODE[s.quality] ?? null;
      row.changedMs = s.timestamp_ms;
    }
    setText(byId('value-error'), '');
    scheduleLayout();
  } catch (err) {
    if (!running) return;
    if (err instanceof ApiError && err.status === 401) {
      onSignedOut();
      return;
    }
    setText(byId('value-error'), 'Could not load the tag list. Retrying.');
    loadTimer = setTimeout(load, RETRY_MS);
  }
}

/** Live state of catalog tag `name` (see `rows`), or undefined before the tag list loads. */
export function tagByName(name) {
  const id = ids.get(name);
  return id === undefined ? undefined : rows.get(id);
}

/** Apply decoded live entries received at `receivedMs`; only changed cells are touched. */
export function applyDeltas(entries, receivedMs) {
  if (!running) return;
  for (const d of entries) {
    const row = rowFor(d.id);
    row.live = true;
    if (row.value === d.value && row.quality === d.quality) continue;
    row.value = d.value;
    row.quality = d.quality;
    row.changedMs = receivedMs;
    paint(row);
  }
}

function onFilter() {
  clearTimeout(filterTimer);
  filterTimer = setTimeout(() => {
    filterText = byId('value-filter').value.trim().toLowerCase();
    page = 0;
    render();
  }, FILTER_DELAY_MS);
}

function turn(step) {
  page = Math.max(0, page + step);
  render();
  byId('values-title').scrollIntoView();
}

/** Wire the filter and pager once. */
export function initValues() {
  byId('value-filter').addEventListener('input', onFilter);
  byId('value-prev').addEventListener('click', () => turn(-1));
  byId('value-next').addEventListener('click', () => turn(1));
}

/** Load the tag list; `out()` runs when the session is gone. */
export function startValues(out) {
  stopValues();
  onSignedOut = out;
  running = true;
  load();
}

/** Forget every tag and clear the screen. */
export function stopValues() {
  running = false;
  clearTimeout(loadTimer);
  clearTimeout(filterTimer);
  clearTimeout(layoutTimer);
  loadTimer = 0;
  filterTimer = 0;
  layoutTimer = 0;
  rows.clear();
  ids.clear();
  order = [];
  shown = [];
  page = 0;
  filterText = '';
  byId('value-filter').value = '';
  byId('value-rows').replaceChildren();
  setText(byId('value-count'), '');
  setText(byId('value-error'), '');
  show(byId('value-empty'), false);
  show(byId('value-pager'), false);
}
