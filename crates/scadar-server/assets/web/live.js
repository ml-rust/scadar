// Live feed: one WebSocket to /ws?alarms=1 carrying value deltas and alarm notices.
//
// Binary messages: concatenated 13-byte little-endian entries, one per changed tag.
//   bytes 0..4   tag id, unsigned 32-bit integer
//   bytes 4..12  value, IEEE-754 64-bit float (bools are 0 or 1, integers exact to 2^53)
//   byte  12     quality code: 0 good, 1 uncertain, 2 bad comm failure, 3 substituted,
//                4 config error, 5 bad sensor failure, 6 stale
// The first binary message after connecting is a snapshot of every tag; later ones carry
// only changes. Entries have no timestamp: the receive time stands in for it.
//
// Text messages: {"type":"alarms","rev":N}, first right after connecting and then on every
// alarm list change; the alarm list is then fetched from /api/alarms.
//
// The session cookie authenticates the upgrade. A lost connection is retried after 1 s,
// doubling up to 30 s, and the delay resets once a connection opens.

const DELTA_LEN = 13;
const RETRY_MIN_MS = 1000;
const RETRY_MAX_MS = 30000;

let socket = null;
let handlers = null;
let retryMs = RETRY_MIN_MS;
let retryTimer = 0;

/** Decode one binary message into `{ id, value, quality }` entries; a trailing partial entry is ignored. */
export function decodeDeltas(buffer) {
  const view = new DataView(buffer);
  const out = [];
  for (let at = 0; at + DELTA_LEN <= view.byteLength; at += DELTA_LEN) {
    out.push({
      id: view.getUint32(at, true),
      value: view.getFloat64(at + 4, true),
      quality: view.getUint8(at + 12),
    });
  }
  return out;
}

function onMessage(event) {
  if (event.data instanceof ArrayBuffer) {
    handlers.values(decodeDeltas(event.data), Date.now());
    return;
  }
  let notice = null;
  try {
    notice = JSON.parse(event.data);
  } catch {
    return;
  }
  if (notice && notice.type === 'alarms' && Number.isFinite(notice.rev)) handlers.alarms(notice.rev);
}

function schedule() {
  const wait = retryMs;
  retryMs = Math.min(retryMs * 2, RETRY_MAX_MS);
  handlers.state(false, wait);
  retryTimer = setTimeout(open, wait);
}

function open() {
  retryTimer = 0;
  if (!handlers) return;
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${scheme}//${location.host}/ws?alarms=1`);
  ws.binaryType = 'arraybuffer';
  socket = ws;
  ws.addEventListener('open', () => {
    if (socket !== ws) return;
    retryMs = RETRY_MIN_MS;
    handlers.state(true, 0);
  });
  ws.addEventListener('message', (event) => {
    if (socket === ws) onMessage(event);
  });
  ws.addEventListener('close', () => {
    if (socket !== ws) return;
    socket = null;
    if (handlers) schedule();
  });
}

/**
 * Open the feed. `on.values(entries, receivedMs)` gets decoded deltas, `on.alarms(rev)`
 * each alarm notice, and `on.state(live, retryInMs)` every connection change.
 */
export function startLive(on) {
  stopLive();
  handlers = on;
  retryMs = RETRY_MIN_MS;
  open();
}

/** Close the feed and stop retrying. */
export function stopLive() {
  handlers = null;
  clearTimeout(retryTimer);
  retryTimer = 0;
  const ws = socket;
  socket = null;
  ws?.close(1000);
}
