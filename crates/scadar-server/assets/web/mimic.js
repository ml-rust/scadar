// Graphics: process graphics (mimics) listed by /api/mimics. The server sanitises each SVG
// at start; here it is parsed as XML (never HTML), checked again, imported node by node,
// and its data-tag elements are bound to the live values kept by values.js.
//
// data-bind modes (scadar-hmi ALLOWED_BIND_MODES):
//   text         element text is the value with its unit
//   fill/stroke  dark when the value is non-zero (running, open, on), white when zero
//   visibility   shown when the value is non-zero, hidden when zero
//   rotate       turned by the value in degrees about its own centre
//   bar-height   height scaled to the value between data-min and data-max (default 0..100),
//                rising from the bottom edge drawn in the file
//   bar-width    width scaled the same way, growing from the left edge
//   state-class  class mimic-state-N, N the rounded value clamped to 0..15
// Every bound element gets mimic-bad on bad or stale quality and mimic-uncertain on
// uncertain or substituted quality. data-faceplate elements open the faceplate on click.
// The drawing lives in a shadow root of #mimic-view with its own stylesheet (/ui/mimic.css),
// so its ids and classes cannot shadow the page's and page CSS cannot restyle it.

import { ApiError, getJson } from './api.js';
import { button, byId, el, setText, show } from './dom.js';
import { closeFaceplate, openFaceplate, refreshFaceplate } from './faceplate.js';
import { tagByName, valueText } from './values.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const ELEMENTS = new Set([
  'svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon', 'text', 'tspan',
  'title', 'desc', 'defs', 'use', 'symbol', 'linearGradient', 'radialGradient', 'stop', 'clipPath',
  'mask', 'marker', 'image',
]);
const IMAGE_DATA = /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]*$/;
const EXTERNAL_URL = /url\(\s*['"]?[^'"#\s]/i;
const ON = '#3a3a3a';
const OFF = '#ffffff';
const BAD = new Set([2, 4, 5, 6]);
const UNCERTAIN = new Set([1, 3]);
const RETRY_MS = 5000;

let running = false;
let onSignedOut = () => {};
let mimics = [];
let currentId = '';
let bindings = [];
let loadSeq = 0;
let retryTimer = 0;

/** True when every node is an allowed SVG element with no handler, style, or outside link. */
function safeTree(root) {
  if (root.namespaceURI !== SVG_NS || root.localName !== 'svg') return false;
  for (const node of [root, ...root.querySelectorAll('*')]) {
    if (node.namespaceURI !== SVG_NS || !ELEMENTS.has(node.localName)) return false;
    for (const attr of node.attributes) {
      const name = attr.name.toLowerCase();
      const value = attr.value.replace(/[\s\u0000-\u001f]/g, '').toLowerCase();
      if (name.startsWith('on') || name === 'style') return false;
      if (value.includes('javascript:') || value.includes('vbscript:') || EXTERNAL_URL.test(value)) return false;
      const link = name === 'href' || name.endsWith(':href');
      const imageData = node.localName === 'image' && IMAGE_DATA.test(attr.value.trim());
      if (link && !attr.value.startsWith('#') && !imageData) return false;
    }
  }
  return true;
}

/** The shadow root of the graphic container, created on first use. */
function viewRoot() {
  const host = byId('mimic-view');
  return host.shadowRoot ?? host.attachShadow({ mode: 'open' });
}

/** Replace the shadow root content: the stylesheet link, then `nodes`. */
function showInView(...nodes) {
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = '/ui/mimic.css';
  viewRoot().replaceChildren(link, ...nodes);
}

/** Parse SVG text as XML into a node of this document, or null when it fails a check. */
function parseSvg(text) {
  const doc = new DOMParser().parseFromString(text, 'image/svg+xml');
  if (doc.getElementsByTagName('parsererror').length > 0) return null;
  if (!safeTree(doc.documentElement)) return null;
  return document.importNode(doc.documentElement, true);
}

function num(node, name, fallback) {
  const v = Number.parseFloat(node.getAttribute(name) ?? '');
  return Number.isFinite(v) ? v : fallback;
}

function bindingOf(node) {
  const b = {
    node,
    tag: node.getAttribute('data-tag') ?? '',
    mode: node.getAttribute('data-bind') ?? '',
    min: num(node, 'data-min', 0),
    max: num(node, 'data-max', 100),
    x: num(node, 'x', 0),
    y: num(node, 'y', 0),
    width: num(node, 'width', 0),
    height: num(node, 'height', 0),
    transform: node.getAttribute('transform') ?? '',
    centre: null,
    stateClass: '',
  };
  if (node.hasAttribute('data-faceplate')) {
    node.classList.add('mimic-faceplate');
    node.setAttribute('tabindex', '0');
    node.setAttribute('role', 'button');
    node.setAttribute('aria-label', `Open faceplate of ${b.tag}`);
    node.addEventListener('click', () => openFaceplate(b.tag));
    node.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      openFaceplate(b.tag);
    });
  }
  return b;
}

function fraction(b, v) {
  const span = b.max - b.min;
  if (!(span > 0)) return 0;
  return Math.min(1, Math.max(0, (v - b.min) / span));
}

function rotate(b, v) {
  if (!Number.isFinite(v)) return;
  if (!b.centre) {
    const box = b.node.getBBox();
    if (box.width === 0 && box.height === 0) return;
    b.centre = [box.x + box.width / 2, box.y + box.height / 2];
  }
  const [cx, cy] = b.centre;
  b.node.setAttribute('transform', `${b.transform} rotate(${v} ${cx} ${cy})`.trim());
}

function stateClass(b, v) {
  const next = `mimic-state-${Math.min(15, Math.max(0, Math.round(v)))}`;
  if (b.stateClass === next) return;
  if (b.stateClass) b.node.classList.remove(b.stateClass);
  b.node.classList.add(next);
  b.stateClass = next;
}

function paint(b) {
  const row = tagByName(b.tag);
  const v = row ? row.value : null;
  const q = row ? row.quality : null;
  b.node.classList.toggle('mimic-bad', q === null || BAD.has(q) || q > 6);
  b.node.classList.toggle('mimic-uncertain', UNCERTAIN.has(q));
  if (b.mode === 'text') {
    const text = v === null ? '----' : valueText(row);
    if (b.node.textContent !== text) b.node.textContent = text;
  }
  // NaN (a bad float from the feed) leaves the drawing as it was.
  if (v === null || Number.isNaN(v)) return;
  const node = b.node;
  if (b.mode === 'fill') node.setAttribute('fill', v !== 0 ? ON : OFF);
  else if (b.mode === 'stroke') node.setAttribute('stroke', v !== 0 ? ON : OFF);
  else if (b.mode === 'visibility') node.setAttribute('visibility', v !== 0 ? 'visible' : 'hidden');
  else if (b.mode === 'rotate') rotate(b, v);
  else if (b.mode === 'bar-height') {
    const h = b.height * fraction(b, v);
    node.setAttribute('height', String(h));
    node.setAttribute('y', String(b.y + b.height - h));
  } else if (b.mode === 'bar-width') node.setAttribute('width', String(b.width * fraction(b, v)));
  else if (b.mode === 'state-class') stateClass(b, v);
}

/** Repaint the bindings of tags in `entries`; called with each live feed batch. */
export function applyGraphics(entries) {
  if (!running || bindings.length === 0) return;
  const changed = new Set(entries.map((e) => e.id));
  for (const b of bindings) {
    const row = tagByName(b.tag);
    if (!row || changed.has(row.id)) paint(b);
  }
  refreshFaceplate();
}

function markSelected() {
  for (const node of byId('mimic-list').querySelectorAll('button')) {
    const on = node.dataset.id === currentId;
    if (on) node.setAttribute('aria-current', 'true');
    else node.removeAttribute('aria-current');
  }
}

function failed(err, message) {
  if (err instanceof ApiError && err.status === 401) {
    onSignedOut();
    return;
  }
  setText(byId('mimic-error'), message);
}

async function select(id) {
  currentId = id;
  markSelected();
  closeFaceplate();
  const seq = ++loadSeq;
  setText(byId('mimic-error'), '');
  try {
    const res = await fetch(`/api/mimics/${encodeURIComponent(id)}`, {
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'image/svg+xml' },
    });
    if (!res.ok) throw new ApiError(res.status, '');
    const text = await res.text();
    if (seq !== loadSeq || !running) return;
    const root = parseSvg(text);
    if (!root) {
      setText(byId('mimic-error'), 'This graphic was refused: it is not a plain SVG drawing.');
      showInView();
      bindings = [];
      return;
    }
    root.classList.add('mimic');
    root.setAttribute('role', 'img');
    root.setAttribute('aria-label', mimics.find((m) => m.id === id)?.title ?? id);
    showInView(root);
    bindings = [...root.querySelectorAll('[data-tag]')].map(bindingOf);
    for (const b of bindings) paint(b);
  } catch (err) {
    if (seq === loadSeq && running) failed(err, 'Could not load the graphic.');
  }
}

async function load() {
  retryTimer = 0;
  if (!running) return;
  try {
    const reply = await getJson('/api/mimics');
    if (!running) return;
    mimics = Array.isArray(reply.mimics) ? reply.mimics : [];
    byId('mimic-list').replaceChildren(
      ...mimics.map((m) => {
        const item = el('li');
        const b = button(m.title, '', () => select(m.id));
        b.dataset.id = m.id;
        item.append(b);
        return item;
      }),
    );
    show(byId('mimic-empty'), mimics.length === 0);
    setText(byId('mimic-error'), '');
    if (mimics.length > 0) select(mimics.some((m) => m.id === currentId) ? currentId : mimics[0].id);
  } catch (err) {
    if (!running) return;
    failed(err, 'Could not load the list of graphics. Retrying.');
    if (running && !(err instanceof ApiError && err.status === 401)) retryTimer = setTimeout(load, RETRY_MS);
  }
}

/** Load the list of graphics; `out()` runs when the session is gone. */
export function startGraphics(out) {
  stopGraphics();
  onSignedOut = out;
  running = true;
  load();
}

/** Drop the graphic and its bindings and clear the screen. */
export function stopGraphics() {
  running = false;
  loadSeq += 1;
  clearTimeout(retryTimer);
  retryTimer = 0;
  mimics = [];
  bindings = [];
  closeFaceplate();
  byId('mimic-list').replaceChildren();
  viewRoot().replaceChildren();
  setText(byId('mimic-error'), '');
  show(byId('mimic-empty'), false);
}
