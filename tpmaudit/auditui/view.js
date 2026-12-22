// The only source of evidence is one detached response from /audit/capture.
// Keep cursors and lifetime IDs as strings. Neither survives a stream change.
import { node, button, text, number, link, timeKnown } from './ui.js';
import { renderOverview, stateDetail } from './inventory.js';
import { eventDetail } from './trace.js';
import { matchesRow, idOf, verticalPCRIndex, renderRows } from './rows.js';
import { draw as drawTimeline } from './timeline.js';

const $ = (id) => document.getElementById(id);
/** @type {HTMLInputElement} */
const query = document.querySelector('input[type="search"]');
/** @type {HTMLButtonElement} */
const refreshButton = document.querySelector('button#refresh');
const blankView = () => ({
  mode: 'trace',
  overview: { id: 'device', scroll: 0 },
  trace: { id: '', q: '', refused: false, tab: 'overview', scroll: 0 },
  state: { id: 'device', q: '', scroll: 0 },
});
let capture,
  visible = [],
  ui = blankView();
const current = () => ui[ui.mode];
const scrollArea = () => (ui.mode === 'overview' ? $('overviewPage') : $('rows'));
const inspecting = () => ui.mode === 'state';
const data = () => (inspecting() ? capture.Items : capture.Events);
const defaultEvent = () => capture.Events.findLast((e) => e.Failed) || capture.Events.at(-1);
const matches = (row) => matchesRow(row, current(), inspecting());

function remember(push = false) {
  if (!capture || !capture.Stream) return;
  current().scroll = scrollArea().scrollTop;
  const params = new URLSearchParams({ stream: capture.Stream, view: ui.mode, id: current().id });
  history[push ? 'pushState' : 'replaceState']({ stream: capture.Stream, ui }, '', '#' + params);
}

// Changing views keeps a separate query and scroll position for each list.
function navigate(mode, id) {
  remember();
  const switching = mode !== ui.mode;
  ui.mode = mode;
  const v = current();
  if (id !== undefined) {
    v.id = id;
    const row = data().find((x) => idOf(x) === id);
    if (row && !matches(row)) {
      v.q = '';
      if (v.refused && !row.Failed) v.refused = false;
    }
  }
  render();
  if (id !== undefined) {
    centerSelection(!switching);
    if (switching && $('detail').getBoundingClientRect().top >= innerHeight) {
      $('detail').scrollIntoView({ block: 'start' });
    }
  } else if (switching) scrollArea().scrollTop = v.scroll;
  remember(true);
}

function restore() {
  const params = new URLSearchParams(location.hash.slice(1));
  const stream = params.get('stream');
  ui = blankView();
  ui.trace.id = defaultEvent()?.Cursor || '';
  if (!capture.Events.length) ui.mode = 'state';
  // Reject links into another device, even when the new cursor happens to exist.
  if (params.has('id') && (!stream || stream !== capture.Stream)) {
    oldStream();
    return;
  }
  $('work').hidden = false;
  if (history.state?.stream === capture.Stream && history.state.ui) ui = { ...ui, ...history.state.ui };
  else if (params.get('id')) {
    ui.mode = ['overview', 'state'].includes(params.get('view')) ? params.get('view') : 'trace';
    current().id = params.get('id');
  }
  render();
  if (history.state?.ui) scrollArea().scrollTop = current().scroll;
  else centerSelection();
  remember();
}

function oldStream() {
  $('work').hidden = true;
  $('boundary').textContent = '';
  $('notice').hidden = false;
  $('notice').replaceChildren(
    'The simulator was reopened. This link belongs to a different capture. ',
    link('Open current capture', '/audit'),
  );
}

function centerSelection(onlyIfOutside = false) {
  if (ui.mode === 'overview') return;
  const row = $('rows').querySelector('[aria-current]');
  if (!row) return;
  const r = row.getBoundingClientRect(),
    box = $('rows').getBoundingClientRect();
  if (onlyIfOutside && r.top >= box.top + (inspecting() ? 34 : 0) && r.bottom <= box.bottom) return;
  $('rows').scrollTop += (r.top + r.bottom - box.top - box.bottom) / 2;
}

function followLifetime(id) {
  remember();
  ui.trace.q = id;
  ui.trace.refused = false;
  render();
  centerSelection();
  remember(true);
}

function applyFilter(clear = false) {
  const v = current();
  v.q = clear ? '' : query.value;
  if (clear) v.refused = false;
  const items = data().filter(matches);
  if (!items.some((x) => idOf(x) === v.id)) v.id = idOf(items[0] || {}) || '';
  render();
  centerSelection();
  remember();
}

function render() {
  const state = inspecting(),
    v = current();
  $('notice').textContent = [capture.Atomic ? '' : 'Separate snapshot and trace reads.', capture.Notice]
    .filter(Boolean)
    .join(' ');
  $('notice').hidden = !$('notice').textContent;
  updateControls();
  for (const id of ['overview', 'trace', 'state']) {
    if (id === ui.mode) $(id).setAttribute('aria-current', 'page');
    else $(id).removeAttribute('aria-current');
  }
  const overview = ui.mode === 'overview';
  $('overviewPage').hidden = !overview;
  document.querySelector('.workspace').toggleAttribute('hidden', overview);
  document.querySelector('.search').toggleAttribute('hidden', overview);
  $('filter').hidden = overview;
  if (overview) {
    document.querySelector('h1').textContent = 'Overview';
    $('timeline').hidden = true;
    visible = [];
    renderOverview($('overviewPage'), capture, navigate);
    return;
  }
  document.querySelector('h1').textContent = state ? 'Device state' : 'Command trace';
  query.placeholder =
    innerWidth < 720
      ? 'Search'
      : state
        ? 'Find a resource, handle, lifetime or PCR 7'
        : 'Search commands, handles, #events or lifetimes';
  query.value = v.q;
  $('filter').textContent = state
    ? '← Trace ' + (ui.trace.id ? number(ui.trace.id) : '')
    : 'Refused (' + capture.Events.filter((e) => e.Failed).length + ')';
  $('filter').setAttribute('aria-pressed', String(!!v.refused));
  visible = data().filter(matches);
  const filtered = !!(v.refused || v.q);
  $('scope').textContent = state
    ? v.q
      ? 'State results'
      : 'Current snapshot'
    : v.refused
      ? v.q
        ? 'Search in refusals'
        : 'TPM refusals'
      : v.q
        ? 'Search results'
        : 'Recent events';
  $('count').textContent =
    (filtered ? visible.length + ' of ' : '') + data().length + (state ? ' resources' : ' events');
  $('clear').hidden = !filtered;
  $('order').hidden = filtered;
  $('order').textContent = state ? 'At ' + number(capture.Cursor) : 'Oldest first ↓';
  $('scope').parentElement.classList.toggle('filtered', filtered);
  $('columns').hidden = state;
  $('rows').parentElement.classList.toggle('untimed', !capture.Events.some(timeKnown));
  if (state) $('timeline').hidden = true;
  else
    drawTimeline($('timeline'), capture.Events, new Set(visible.map(idOf)), v.id, (id) =>
      navigate('trace', id),
    );
  $('footer').replaceChildren(
    state ? 'Current state only' : link('Full history · classic viewer ↗', '/commands'),
  );
  renderRows($('rows'), visible, {
    mode: ui.mode,
    id: v.id,
    events: capture.Events,
    livePage,
    navigate,
  });
  const selected = visible.find((row) => idOf(row) === v.id);
  if (!selected) emptyDetail();
  else if (state) stateDetail($('detail'), selected, capture, { state: v, navigate, remember });
  else showEvent(selected);
  $('detail').scrollTop = 0;
}

function showEvent(event) {
  eventDetail($('detail'), event, capture, {
    currentTab: ui.trace.tab,
    navigate,
    followLifetime,
    selectTab(key) {
      ui.trace.tab = key;
      showEvent(event);
      remember();
    },
  });
}

function emptyDetail() {
  const v = current();
  const message = v.id
    ? 'Selection unavailable at this boundary'
    : !data().length
      ? 'No records available'
      : 'No matches';
  const actions = [];
  if (v.id && data().length) {
    actions.push(text('The selected record is outside this view. '));
    actions.push(
      button(inspecting() ? 'Open device' : 'Open newest event', 'btn', () =>
        navigate(ui.mode, inspecting() ? 'device' : capture.Events.at(-1).Cursor),
      ),
    );
  } else if (v.q || v.refused) actions.push(button('Clear filters', 'btn', () => applyFilter(true)));
  else if (!inspecting()) actions.push(button('Inspect current state', 'btn', () => navigate('state')));
  $('detail').replaceChildren(node('h2', '', message), ...actions);
}

// Live mode is opt-in. The read-only viewer follows the latest command
// until the reader selects something. Pausing never stops the simulator.
const livePage = new URLSearchParams(location.search).get('live') === '1';
let following = livePage && !location.hash;
let pending, timer;

function updateControls() {
  $('live').hidden = !livePage || !!capture?.Closed;
  refreshButton.hidden = livePage;
  $('live').textContent = following ? 'Pause' : 'Resume';
  $('live').title = following
    ? 'Freeze this capture for inspection'
    : 'Clear filters and follow the newest command';
  $('boundary').classList.toggle('following', following);
  if (!capture || $('work').hidden) return;
  const status = capture.Closed
    ? livePage
      ? 'Complete'
      : 'Closed'
    : !livePage
      ? 'Snapshot'
      : following
        ? 'Live'
        : 'Paused';
  $('boundary').textContent = status + ' · ' + number(capture.Cursor);
}

function pause() {
  if (!following) return;
  following = false;
  clearTimeout(timer);
  pending?.abort();
  updateControls();
}

function showLatest(next) {
  // Keep the last command in the inspector when the host closes the device.
  // The close record remains selectable at the end of the list.
  const finalCommand = next.Closed && next.Events.findLast((e) => !e.Host);
  const target = (finalCommand || next.Events.at(-1))?.Cursor || '';
  const unchanged =
    capture &&
    capture.Stream === next.Stream &&
    capture.Cursor === next.Cursor &&
    capture.Closed === next.Closed &&
    capture.Notice === next.Notice;
  if (
    unchanged &&
    $('notice').hidden &&
    ui.mode === 'trace' &&
    ui.trace.id === target &&
    !ui.trace.q &&
    !ui.trace.refused &&
    ui.trace.tab === 'overview' &&
    !$('work').hidden
  )
    return;
  capture = next;
  ui = blankView();
  ui.trace.id = target;
  $('work').hidden = false;
  render();
  centerSelection();
  remember();
}

async function refresh() {
  clearTimeout(timer);
  pending?.abort();
  const request = new AbortController();
  pending = request;
  refreshButton.disabled = true;
  try {
    const response = await fetch('/audit/capture', { cache: 'no-store', signal: request.signal });
    const next = await response.json();
    if (request.signal.aborted) return;
    if (!response.ok && !next.Notice) throw new Error();
    if (!next.Items?.length) {
      $('notice').textContent = next.Notice || 'No inspection data available.';
      $('notice').hidden = false;
      $('work').hidden = true;
      $('boundary').textContent = '';
      capture = null;
      pause();
      return;
    }
    if (following) {
      if (capture && next.Stream !== capture.Stream) {
        pause();
        oldStream();
        return;
      }
      showLatest(next);
      if (next.Closed || !next.Tracing) pause();
    } else if (!capture) {
      capture = next;
      restore();
    } else {
      if (capture.Stream !== next.Stream) {
        capture = next;
        restore();
        return;
      }
      if ($('work').hidden) {
        capture = next;
        restore();
        return;
      }
      const top = $('detail').scrollTop;
      capture = next;
      if (!ui.trace.id && !ui.trace.q && !ui.trace.refused) ui.trace.id = defaultEvent()?.Cursor || '';
      render();
      centerSelection();
      $('detail').scrollTop = top;
      remember();
    }
  } catch {
    if (request.signal.aborted) return;
    pause();
    $('notice').hidden = false;
    $('notice').textContent = capture
      ? 'Refresh failed. Showing the previous capture.'
      : 'Capture unavailable. Try refreshing.';
  } finally {
    if (pending === request) {
      pending = null;
      refreshButton.disabled = false;
      updateControls();
      if (following) timer = setTimeout(refresh, 750);
    }
  }
}

$('overview').onclick = () => navigate('overview');
$('trace').onclick = () => navigate('trace');
$('state').onclick = () => navigate('state');
query.oninput = () => applyFilter();
$('clear').onclick = () => applyFilter(true);
$('filter').onclick = () => {
  if (inspecting()) return navigate('trace');
  ui.trace.refused = !ui.trace.refused;
  applyFilter();
};
refreshButton.onclick = refresh;
$('live').onclick = () => {
  if (following) return pause();
  if (capture && $('work').hidden) {
    location.assign('/audit?live=1');
    return;
  }
  following = true;
  updateControls();
  refresh();
};
// Stop before a selection changes, including keyboard and history navigation.
// A pending response must not replace the record under the pointer.
for (const region of [$('work'), document.querySelector('nav')]) {
  for (const event of ['pointerdown', 'click', 'focusin', 'wheel']) {
    region.addEventListener(event, pause, { capture: true, passive: true });
  }
}
updateControls();
window.addEventListener('popstate', () => {
  pause();
  if (capture) restore();
});
document.addEventListener('keydown', (e) => {
  if (!capture || $('work').hidden || ui.mode === 'overview' || e.ctrlKey || e.metaKey || e.altKey)
    return;
  if (['Escape', 'ArrowUp', 'ArrowDown', '/'].includes(e.key)) pause();
  if (e.key === 'Escape') {
    applyFilter(true);
    return;
  }
  if (e.target === query && e.key !== 'Enter') return;
  if (e.key === '/') {
    e.preventDefault();
    query.focus();
    query.select();
    return;
  }
  if (!(e.target instanceof Element)) return;
  const onPCR = e.target.classList.contains('pcr-index');
  const horizontal = onPCR && ['ArrowLeft', 'ArrowRight'].includes(e.key);
  if (!horizontal && !['ArrowUp', 'ArrowDown', 'Enter'].includes(e.key)) return;
  if (!visible.length || $('detail').contains(e.target)) return;
  if (e.key === 'Enter' && e.target !== query) return;
  e.preventDefault();
  if (e.key !== 'Enter') {
    const i = visible.findIndex((r) => idOf(r) === current().id);
    const forward = e.key === 'ArrowDown' || e.key === 'ArrowRight';
    const index =
      onPCR && !horizontal ? verticalPCRIndex($('rows'), e.target, forward) : i + (forward ? 1 : -1);
    const next = visible[Math.max(0, Math.min(visible.length - 1, index))];
    current().id = idOf(next);
    render();
    centerSelection(true);
    remember();
  }
  const active = $('rows').querySelector('[aria-current]');
  if (active instanceof HTMLElement) active.focus({ preventScroll: true });
});
refresh();
