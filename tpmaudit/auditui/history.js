// The snapshot stays at its capture cursor. Only the displayed trace window moves.
// Count back from the preview so paging in either direction never skips an event.
import { number } from './ui.js';

export async function readCapture(signal) {
  const fallback = 'Capture unavailable. Try refreshing.';
  try {
    const response = await fetch('/audit/capture', { cache: 'no-store', signal });
    const capture = await response.json();
    if (!response.ok) return { error: capture.Notice || fallback };
    return { capture };
  } catch {
    return { error: fallback };
  }
}

export function sameCapture(previous, next) {
  return (
    previous &&
    previous.Stream === next.Stream &&
    previous.Cursor === next.Cursor &&
    previous.Closed === next.Closed &&
    previous.Notice === next.Notice &&
    previous.Oldest === next.Oldest &&
    previous.Atomic === next.Atomic
  );
}

export function inCapture(latest, cursor) {
  return (
    latest.Events.length > 0 &&
    /^\d{1,20}$/.test(cursor) &&
    BigInt(cursor) > 0n &&
    BigInt(cursor) >= BigInt(latest.Oldest) &&
    BigInt(cursor) <= BigInt(latest.Cursor)
  );
}

export function exactCursor(query) {
  return /^#0*(\d{1,20})$/.exec(query.trim())?.[1];
}

export function adjacent(page, direction) {
  if (!page.Events.length) return '';
  const edge = direction < 0 ? page.Events[0] : page.Events.at(-1);
  return String(BigInt(edge.Cursor) + BigInt(direction));
}

export function rangeLabel(page) {
  return number(page.Events[0].Cursor) + '–' + number(page.Events.at(-1).Cursor);
}

async function readRange(stream, first, last, signal) {
  const params = new URLSearchParams({ stream, first: String(first), last: String(last) });
  const response = await fetch('/audit/history?' + params, { cache: 'no-store', signal });
  return { ok: response.ok, status: response.status, page: await response.json() };
}

async function pageAt(latest, cursor, signal) {
  const end = BigInt(latest.Events[0].Cursor);
  if (BigInt(cursor) >= end) return { capture: latest };
  const size = BigInt(latest.PageSize);
  const last = end - 1n - ((end - 1n - BigInt(cursor)) / size) * size;
  const first = last - size + 1n;
  const oldest = BigInt(latest.Oldest) || 1n;
  const start = first < oldest ? oldest : first;
  let retained = oldest;
  let result = await readRange(latest.Stream, start, last, signal);
  // A paused capture can outlive the start of this page. Retry once,
  // only if the exact cursor is still in the original interval.
  if (result.status === 410 && result.page.Oldest && !signal.aborted) {
    const next = BigInt(result.page.Oldest);
    if (next > start && next <= BigInt(cursor)) {
      retained = next;
      result = await readRange(latest.Stream, retained, last, signal);
    }
  }
  if (!result.ok)
    return {
      error: result.page.Notice || 'Unable to read history. Try again.',
      stale: result.status === 409,
    };
  return {
    capture: {
      ...latest,
      Oldest: String(retained),
      Events: result.page.Events,
      Notice:
        (retained > oldest ? 'Events before ' + number(retained) + ' have expired. ' : '') +
        'Earlier commands · State still shows the snapshot at ' +
        number(latest.Cursor) +
        '.',
    },
  };
}

// A filtered search skips empty windows without accumulating the trace in memory.
// Direction zero opens an exact cursor even if the previous filter hides it.
export async function findPage(latest, cursor, direction, { signal, matches, reading }) {
  while (inCapture(latest, cursor)) {
    reading(cursor);
    let result;
    try {
      result = await pageAt(latest, cursor, signal);
    } catch {
      return { error: 'Unable to read history. Try again.' };
    }
    if (signal.aborted || result.error) return result;
    const page = result.capture;
    if (!direction) return { capture: page, cursor };
    const row = direction < 0 ? page.Events.findLast(matches) : page.Events.find(matches);
    if (row) return { capture: page, cursor: row.Cursor };
    cursor = adjacent(page, direction);
    if (BigInt(cursor) < BigInt(page.Oldest)) break;
  }
  return { error: direction < 0 ? 'No older matches.' : 'No newer matches.' };
}
