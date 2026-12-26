import {
  readCapture,
  sameCapture,
  adjacent,
  exactCursor,
  inCapture,
  findPage,
  rangeLabel,
} from './history.js';
import { node, button, text, number, link, timeKnown } from './ui.js';
import { renderOverview, stateDetail } from './inventory.js';
import { eventDetail } from './trace.js';
import {
  matchesRow,
  idOf,
  selectMatch,
  blankView,
  restoreSelection,
  refreshSelection,
  liveSelection,
} from './selection.js';
import { verticalPCRIndex, renderRows } from './rows.js';
import { draw as drawTimeline } from './timeline.js';

const $ = (id) => document.getElementById(id);
/** @type {HTMLInputElement} */
const query = document.querySelector('input[type="search"]');
/** @type {HTMLButtonElement} */
const refreshButton = document.querySelector('button#refresh');
// Browsing replaces only the trace window. Overview always uses the latest capture.
let latest,
  capture,
  visible = [],
  ui = blankView();
const current = () => ui[ui.mode];
const scrollArea = () => (ui.mode === 'overview' ? $('overviewPage') : $('rows'));
const inspecting = () => ui.mode === 'state';
const data = () => (inspecting() ? capture.Items : capture.Events);
const matches = (row) => matchesRow(row, current(), inspecting());

function remember(push = false) {
  if (!capture?.Stream || $('work').hidden) return;
  current().scroll = scrollArea().scrollTop;
  const params = new URLSearchParams({ stream: capture.Stream, view: ui.mode, id: current().id });
  history[push ? 'pushState' : 'replaceState']({ stream: capture.Stream, ui }, '', '#' + params);
}

// Changing views keeps a separate query and scroll position for each list.
function navigate(mode, id, page = capture) {
  if (!capture || $('work').hidden) return;
  remember();
  capture = ui.mode === 'overview' && mode === 'trace' && id !== undefined ? latest : page;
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
  const restored = restoreSelection(capture, new URLSearchParams(location.hash.slice(1)), history.state);
  if (!restored) return oldStream();
  ui = restored;
  $('work').hidden = false;
  render();
  if (outsidePreview(ui.trace.id)) {
    browse(ui.trace.id, 0, true);
    return;
  }
  if (history.state?.ui && history.state.stream === capture.Stream)
    scrollArea().scrollTop = current().scroll;
  else centerSelection();
  remember();
}

function oldStream() {
  cancelBrowse();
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
  selectMatch(data(), v, inspecting());
  render();
  centerSelection();
  remember();
}

function outsidePreview(id) {
  return inCapture(latest, id) && BigInt(id) < BigInt(latest.Events[0].Cursor);
}

let browsing;
function cancelBrowse() {
  browsing?.abort();
  browsing = undefined;
}

function renderFooter() {
  const footer = $('footer');
  const paged = !inspecting() && inCapture(latest, adjacent(latest, -1));
  $('shortcuts').hidden = !!paged;
  footer.replaceChildren();
  if (!paged) {
    footer.textContent = inspecting()
      ? 'Current state only'
      : capture.Events.length
        ? rangeLabel(capture)
        : '';
    return;
  }
  const filtered = ui.trace.q.trim() || ui.trace.refused;
  const older = adjacent(capture, -1),
    newer = adjacent(capture, 1);
  if (inCapture(capture, older))
    footer.append(button(filtered ? '← Older matches' : '← Older', '', () => browse(older, -1)));
  footer.append(text(rangeLabel(capture)));
  if (inCapture(latest, newer)) {
    footer.append(button(filtered ? 'Newer matches →' : 'Newer →', '', () => browse(newer, 1)));
    footer.append(button('Latest', '', () => browse(latest.Cursor)));
  }
}

async function browse(cursor, direction = 0, restoring = false) {
  cancelBrowse();
  const request = new AbortController();
  browsing = request;
  const progress = text('');
  $('footer').replaceChildren(
    progress,
    button('Cancel', '', () => {
      cancelBrowse();
      renderFooter();
    }),
  );
  const result = await findPage(latest, cursor, direction, {
    signal: request.signal,
    matches: (event) => matchesRow(event, ui.trace, false),
    reading: (id) => {
      progress.textContent = 'Reading ' + number(id) + '…';
    },
  });
  if (request.signal.aborted) return;
  browsing = undefined;
  if (result.stale) return oldStream();
  if (result.error) {
    renderFooter();
    renderNotice(result.error);
    return;
  }
  if (!restoring) return navigate('trace', result.cursor, result.capture);
  capture = result.capture;
  render();
  centerSelection();
  remember();
}

function renderNotice(problem = '') {
  $('notice').textContent = [
    refreshFailed ? 'Refresh failed. Showing the previous capture.' : '',
    problem,
    capture.Atomic ? '' : 'Separate snapshot and trace reads.',
    ui.mode === 'overview' ? latest.Notice : capture.Notice,
  ]
    .filter(Boolean)
    .join(' ');
  $('notice').hidden = !$('notice').textContent;
}

function render() {
  cancelBrowse();
  const state = inspecting(),
    v = current();
  renderNotice();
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
    renderOverview($('overviewPage'), latest, navigate);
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
  $('filter').title = state
    ? 'Return to the trace'
    : 'Refusals in this window. Use Older matches to search earlier events.';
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
        : capture === latest
          ? 'Recent events'
          : 'Earlier events';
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
  renderFooter();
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
  const target = !inspecting() && exactCursor(v.q);
  const missing = target && !capture.Events.some((e) => e.Cursor === target);
  const canJump = missing && inCapture(capture, target);
  let message = inspecting() ? 'No matches' : 'No matches in this window';
  if (!data().length) message = 'No records available';
  if (v.id) message = 'Selection unavailable at this boundary';
  if (canJump) message = 'Event in another window';
  else if (missing && BigInt(target) < BigInt(capture.Oldest)) message = 'Event expired';
  const actions = [];
  if (canJump) {
    actions.push(button('Open ' + number(target), 'btn', () => browse(target)));
  } else if (v.id && data().length) {
    actions.push(text('The selected record is outside this view. '));
    actions.push(
      button(inspecting() ? 'Open device' : 'Open newest event', 'btn', () =>
        inspecting() ? navigate('state', 'device') : navigate('trace', latest.Cursor, latest),
      ),
    );
  } else if (v.q || v.refused) {
    if (!inspecting() && !target && inCapture(capture, adjacent(capture, -1)))
      actions.push(button('Find older matches', 'btn', () => browse(adjacent(capture, -1), -1)));
    actions.push(button('Clear filters', 'btn', () => applyFilter(true)));
  } else if (!inspecting())
    actions.push(button('Inspect current state', 'btn', () => navigate('state')));
  $('detail').replaceChildren(node('h2', '', message), ...actions);
}

// Live mode is opt-in. The read-only viewer follows the latest command
// until the reader selects something. Pausing never stops the simulator.
const livePage = new URLSearchParams(location.search).get('live') === '1';
let following = livePage && !location.hash;
let pending,
  timer,
  refreshFailed = false;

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
  $('boundary').textContent = (refreshFailed ? 'Stale' : status) + ' · ' + number(capture.Cursor);
}

function pause() {
  if (!following) return;
  following = false;
  clearTimeout(timer);
  pending?.abort();
  updateControls();
}

function showLatest(next) {
  const selection = liveSelection(next);
  if (
    sameCapture(capture, next) &&
    !refreshFailed &&
    ui.mode === 'trace' &&
    ui.trace.id === selection.trace.id &&
    !ui.trace.q &&
    !ui.trace.refused &&
    ui.trace.tab === 'overview' &&
    !$('work').hidden
  )
    return;
  latest = capture = next;
  refreshFailed = false;
  ui = selection;
  $('work').hidden = false;
  render();
  centerSelection();
  remember();
}

async function refresh() {
  cancelBrowse();
  clearTimeout(timer);
  pending?.abort();
  const request = new AbortController();
  pending = request;
  refreshButton.disabled = true;
  try {
    const { capture: next, error } = await readCapture(request.signal);
    if (request.signal.aborted) return;
    if (error) {
      pause();
      refreshFailed = true;
      if (capture && !$('work').hidden) {
        if (!browsing && ui.mode === 'trace') renderFooter();
        renderNotice();
      } else if (!capture) {
        $('notice').hidden = false;
        $('notice').textContent = error;
      }
      return;
    }
    if (!next.Items?.length) {
      $('notice').textContent = next.Notice || 'No inspection data available.';
      $('notice').hidden = false;
      $('work').hidden = true;
      $('boundary').textContent = '';
      latest = capture = null;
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
    } else {
      const restoreView = !capture || capture.Stream !== next.Stream || $('work').hidden;
      cancelBrowse();
      latest = capture = next;
      refreshFailed = false;
      if (restoreView) return restore();
      const top = $('detail').scrollTop;
      ui = refreshSelection(ui, next);
      render();
      centerSelection();
      $('detail').scrollTop = top;
      remember();
      if (outsidePreview(ui.trace.id)) await browse(ui.trace.id, 0, true);
    }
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
  if (latest) {
    capture = latest;
    restore();
  }
});
document.addEventListener('keydown', (e) => {
  if (!capture || $('work').hidden || ui.mode === 'overview' || e.ctrlKey || e.metaKey || e.altKey)
    return;
  if (['Escape', 'ArrowUp', 'ArrowDown', '/'].includes(e.key)) pause();
  if (e.key === 'Escape') {
    applyFilter(true);
    return;
  }
  if (e.target === query) {
    if (e.key !== 'Enter') return;
    const target = !inspecting() && exactCursor(ui.trace.q);
    if (target && inCapture(capture, target) && !visible.length) {
      e.preventDefault();
      browse(target);
      return;
    }
  }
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
