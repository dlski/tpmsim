import { node } from './ui.js';
// A minute without exchanges separates bursts. Filtering never moves their boundaries.
const GAP = 60e9;
const pad = (n, w = 2) => String(n).padStart(w, '0');
const sig3 = (n) => String(Number(n.toPrecision(3)));
/** @type {Array<[number, string]>} */
const units = [
  [3600e9, 'h'],
  [60e9, 'min'],
  [1e9, 's'],
  [1e6, 'ms'],
  [1e3, 'µs'],
  [1, 'ns'],
];
const span = (ns) => {
  if (!Number.isFinite(ns) || ns < 0) return '—';
  let i = 0;
  while (i < units.length - 1 && ns < units[i][0]) i++;
  let text = sig3(ns / units[i][0]);
  if (Number(text) >= 1000 && i > 0) {
    i--;
    text = sig3(ns / units[i][0]);
  }
  return `${text} ${units[i][1]}`;
};
const offset = (ns) => {
  if (ns == null || !Number.isFinite(ns) || ns < 0) return '—';
  if (ns < 1e6) return '+' + span(ns);
  if (ns < 1e9) return '+' + (ns / 1e6).toFixed(3) + ' ms';
  const ms = Math.round(ns / 1e6);
  if (ms < 60000) return `+${(ns / 1e9).toFixed(3)} s`;
  const h = Math.floor(ms / 3600000),
    m = Math.floor((ms % 3600000) / 60000),
    s = Math.floor((ms % 60000) / 1000);
  return `${pad(h)}:${pad(m)}:${pad(s)}.${pad(ms % 1000, 3)}`;
};
const check = (events) => {
  if (!Array.isArray(events) || events.length < 2) return null;
  let end = 0;
  for (let i = 0; i < events.length; i++) {
    const e = events[i],
      s = e && e.StartNS,
      d = e && e.DurationNS;
    if (
      !Number.isSafeInteger(s) ||
      s < 0 ||
      !Number.isSafeInteger(d) ||
      d < 0 ||
      !Number.isSafeInteger(s + d)
    )
      return null;
    if (i && s < events[i - 1].StartNS) return null;
    if (!i || s + d > end) end = s + d;
  }
  return end - events[0].StartNS > 0 ? end : null;
};
const flags = (base, failed, host, muted, current) =>
  base +
  (failed ? ' failed' : '') +
  (host ? ' host' : '') +
  (muted ? ' muted' : '') +
  (current ? ' current' : '');
const button = (cls, title, label, current) => {
  const b = node('button', cls);
  b.type = 'button';
  b.title = title;
  b.setAttribute('aria-label', label);
  b.setAttribute('aria-current', current ? 'true' : 'false');
  return b;
};
const scale = (cls, start, end) => {
  const wrap = node('div', cls),
    track = node('div', 'track');
  wrap.append(node('span', '', offset(start)), track, node('span', '', offset(end)));
  return { wrap, track };
};
const nearest = (items, t, range) => {
  let best = null,
    bestD = Infinity;
  for (const item of items) {
    const [s, e] = range(item);
    const d = t < s ? s - t : t > e ? t - e : 0;
    if (d < bestD) {
      bestD = d;
      best = item;
    }
  }
  return best;
};
const at = (track, start, end, ev) => {
  const r = track.getBoundingClientRect();
  if (!(r.width > 0) || !(end > start)) return start;
  const f = Math.min(1, Math.max(0, (ev.clientX - r.left) / r.width));
  return start + f * (end - start);
};
const onArrow = (ev, list, index, go) => {
  if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
  ev.preventDefault();
  const next = list[index + (ev.key === 'ArrowRight' ? 1 : -1)];
  if (next) go(next);
};
const draw = (root, events, visible, selected, onPick) => {
  const active = document.activeElement;
  const focusRole =
    active instanceof HTMLElement && root.contains(active) ? active.dataset.role || '' : null;
  if (events.length < 2) {
    root.hidden = true;
    root.replaceChildren();
    return;
  }
  root.hidden = false;
  const maxEnd = check(events);
  // Keep an ordinal axis separate from the elapsed-time axis. Each slot
  // represents one retained record, including those hidden by a filter.
  const timed = maxEnd !== null;
  const start = timed ? events[0].StartNS : 0;
  const totalSpan = timed ? maxEnd - start : events.length;
  const shown = (e) => visible.has(e.Cursor);
  const isSelected = (e) => e.Cursor === selected;
  const firstShown = (list) => list.find(shown);
  const bursts = [];
  if (!timed) bursts.push({ start: 0, end: events.length, items: events });
  else
    for (const e of events) {
      const end = e.StartNS + e.DurationNS,
        cur = bursts.at(-1);
      if (!cur || e.StartNS - cur.end >= GAP) bursts.push({ start: e.StartNS, end, items: [e] });
      else {
        cur.items.push(e);
        cur.end = Math.max(cur.end, end);
      }
    }
  // Reserve space for both time labels before coalescing nearby counts.
  const width = Math.max(50, root.clientWidth - 235);
  const need = (b) => 18 + 7 * String(b.items.length).length;
  while (bursts.length > 1) {
    const allSpan = bursts[bursts.length - 1].end - bursts[0].start;
    let hit = -1;
    for (let i = 0; i < bursts.length - 1; i++) {
      const gapPx = ((bursts[i + 1].start - bursts[i].start) / allSpan) * width;
      if (gapPx < need(bursts[i]) + need(bursts[i + 1]) + 6) {
        hit = i;
        break;
      }
    }
    if (hit < 0) break;
    const a = bursts[hit],
      b = bursts[hit + 1];
    bursts.splice(hit, 2, {
      start: a.start,
      end: Math.max(a.end, b.end),
      items: a.items.concat(b.items),
    });
  }
  const head = node('div', 'timeline-head');
  const title = timed ? 'Elapsed time' : 'Event order';
  root.setAttribute('aria-label', title);
  head.append(node('strong', '', title));
  head.append(
    node(
      'span',
      '',
      timed ? span(totalSpan) + ' · Select an exchange to jump' : 'One slot per event · Select to jump',
    ),
  );
  if (events.some((e) => !shown(e))) head.append(node('span', '', 'Gray events are filtered'));
  if (bursts.length > 1) head.append(node('span', '', 'Select a count to inspect a burst'));
  const selectedBurst = bursts.find((b) => b.items.some(isSelected));
  const currentBurst = selectedBurst || bursts.find((b) => b.items.some(shown)) || bursts[0];
  const enabledEvents = currentBurst.items.filter(shown);
  const activeEvent = enabledEvents.find(isSelected) || enabledEvents[0];
  const parts = [head];
  if (bursts.length > 1) {
    const ovStart = bursts[0].start,
      ovEnd = bursts[bursts.length - 1].end,
      ovSpan = ovEnd - ovStart;
    const ov = scale('scale burst-overview', ovStart, ovEnd);
    const enabledBursts = bursts.filter((b) => b.items.some(shown));
    const activeBurst = enabledBursts.find((b) => b.items.some(isSelected)) || enabledBursts[0];
    for (const b of bursts) {
      const count = b.items.length,
        hasVisible = b.items.some(shown),
        failed = b.items.some((e) => shown(e) && e.Failed);
      const host = b.items.every((e) => e.Host),
        current = b.items.some(isSelected),
        muted = !hasVisible;
      const btn = button(
        flags('burst', failed, host, muted, current),
        `Events: ${count}\nRange: ${offset(b.start)} – ${offset(b.end)}\nSpan: ${span(b.end - b.start)}`,
        `${count} event${count === 1 ? '' : 's'}, ${offset(b.start)} to ${offset(b.end)}${failed ? ', failed' : ''}${host ? ', host' : ''}${muted ? ', filtered' : ''}`,
        current,
      );
      btn.style.left = `${((b.start - ovStart) / ovSpan) * 100}%`;
      btn.textContent = String(count);
      btn.disabled = muted;
      btn.tabIndex = b === activeBurst ? 0 : -1;
      btn.dataset.role = 'burst';
      btn.addEventListener('click', () => {
        const first = firstShown(b.items);
        if (first) onPick(first.Cursor);
      });
      btn.addEventListener('keydown', (ev) =>
        onArrow(ev, enabledBursts, enabledBursts.indexOf(b), (x) => {
          const first = firstShown(x.items);
          if (first) onPick(first.Cursor);
        }),
      );
      ov.track.append(btn);
    }
    ov.track.addEventListener('click', (ev) => {
      if (ev.target !== ov.track) return;
      const t = at(ov.track, ovStart, ovEnd, ev),
        b = nearest(enabledBursts, t, (x) => [x.start, x.end]);
      const first = b && firstShown(b.items);
      if (first) onPick(first.Cursor);
    });
    parts.push(ov.wrap);
  }
  const lStart = currentBurst.start,
    lEnd = currentBurst.end,
    lSpan = lEnd - lStart;
  const local = scale('scale', lStart, lEnd);
  if (!timed) {
    local.wrap.classList.add('ordinal');
    local.wrap.firstChild.textContent = '#' + events[0].Cursor;
    local.wrap.lastChild.textContent = '#' + events.at(-1).Cursor;
  }
  if (bursts.length > 1) {
    const first = currentBurst.items[0].Cursor,
      last = currentBurst.items.at(-1).Cursor;
    local.wrap.prepend(node('strong', '', first === last ? '#' + first : '#' + first + '–#' + last));
  }
  const widthPerEvent = (root.clientWidth - 105) / events.length;
  for (const [index, e] of currentBurst.items.entries()) {
    const isVis = shown(e),
      current = isSelected(e),
      muted = !isVis;
    const label =
      '#' +
      e.Cursor +
      ' ' +
      e.Name +
      (e.Failed ? ' · refused' : '') +
      (e.Host ? ' · host' : '') +
      (muted ? ' · filtered' : '');
    const summary = timed
      ? label + ' · ' + offset(e.StartNS) + (e.Host ? '' : ' · ' + span(e.DurationNS))
      : label;
    const mark = button(flags('mark', e.Failed, e.Host, muted, current), summary, summary, current);
    const left = timed ? e.StartNS - lStart : index;
    const width = timed ? e.DurationNS : 1;
    mark.style.left = (lSpan ? (left / lSpan) * 100 : 0) + '%';
    mark.style.width = (lSpan ? (width / lSpan) * 100 : 0) + '%';
    if (!timed && widthPerEvent < 3) mark.classList.add('dense');
    mark.disabled = muted;
    mark.tabIndex = isVis && e === activeEvent ? 0 : -1;
    mark.dataset.cursor = e.Cursor;
    mark.dataset.role = 'mark';
    mark.addEventListener('click', () => {
      if (isVis) onPick(e.Cursor);
    });
    mark.addEventListener('keydown', (ev) =>
      onArrow(ev, enabledEvents, enabledEvents.indexOf(e), (x) => onPick(x.Cursor)),
    );
    local.track.append(mark);
  }
  local.track.addEventListener('click', (ev) => {
    if (!timed || ev.target !== local.track) return;
    const t = at(local.track, lStart, lEnd, ev),
      e = nearest(enabledEvents, t, (x) => [x.StartNS, x.StartNS + x.DurationNS]);
    if (e) onPick(e.Cursor);
  });
  parts.push(local.wrap);
  root.replaceChildren(...parts);
  if (focusRole != null) {
    const target =
      root.querySelector(focusRole ? `[data-role="${focusRole}"][tabindex="0"]` : '[tabindex="0"]') ||
      root.querySelector('[tabindex="0"]');
    if (target) target.focus({ preventScroll: true });
  }
};

export { draw, span, offset };
