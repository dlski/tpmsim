import { bankCode, result, resourceLabels } from './ui.js';

export const blankView = () => ({
  mode: 'trace',
  overview: { id: 'device', scroll: 0 },
  trace: { id: '', q: '', refused: false, tab: 'overview', scroll: 0 },
  state: { id: 'device', q: '', scroll: 0 },
});

export const idOf = (row) => row.Cursor ?? row.ID;

export function matchesRow(row, v, state) {
  if (v.refused && !row.Failed) return false;
  if (!v.q.trim()) return true;
  // Keep the index exact. A search for PCR 1 should not include PCR 10.
  const query = v.q.replace(/\bpcr\s*(\d+)\b/gi, 'pcr$1');
  const fields = state
    ? [
        row.Address,
        resourceLabels[row.Kind],
        row.Life,
        row.Status,
        row.Summary,
        row.Title,
        row.Attributes?.Type,
        row.Attributes?.Mask,
        ...(row.Attributes?.Flags || []).map((f) => f.Name),
        row.PCR && 'PCR banks ' + bankCode(row.PCR),
        row.PCR?.Algorithm.replaceAll('-', ''),
      ]
    : [
        row.Name,
        row.Code,
        row.Result,
        row.RC,
        result(row),
        ...row.Refs,
        ...(row.Handles || []),
        ...(row.Sessions || []),
        ...(row.Effects || []),
        ...(row.Faults || []),
      ];
  const hay = fields.join(' ').toLowerCase();
  return query
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .every((term) => {
      if (/^pcr\d+$/.test(term)) {
        const index = Number(term.slice(3));
        return state ? row.PCR?.Index === index : row.PCRs?.includes(index) === true;
      }
      if (row.PCR) term = term.replace(/^tpm_alg_/, '');
      if (/^#\d+$/.test(term)) return row.Cursor === term.slice(1).replace(/^0+(?=\d)/, '');
      if (/^l\d+$/.test(term)) return (row.Refs || [row.Life]).includes(term.toUpperCase());
      const code = /^(?:(cc|rc|handle):)?0x([a-f0-9]+)$/.exec(term);
      if (code) {
        const target = parseInt(code[2], 16);
        if (code[1] === 'handle')
          return state
            ? (row.PCR?.Index ?? row.Handle) === target
            : row.HandleRefs?.includes(target) === true;
        if (code[1])
          return [code[1] === 'cc' ? row.Code : row.RC].some((x) => x && Number(x) === target);
        return (hay.match(/0x[0-9a-f]+/g) || []).some((x) => Number(x) === target);
      }
      return hay.includes(term.replace(/^tpm2_/, ''));
    });
}

export function selectMatch(rows, view, state) {
  const items = rows.filter((row) => matchesRow(row, view, state));
  if (!items.some((row) => idOf(row) === view.id)) view.id = items.length ? idOf(items[0]) : '';
}

// Keep explicit selections, including an expired event. A refresh should
// never silently replace the record the reader was inspecting.
export function refreshSelection(ui, next) {
  const trace = { ...ui.trace };
  const state = { ...ui.state };
  if (!trace.id) {
    if (trace.q || trace.refused) selectMatch(next.Events, trace, false);
    else trace.id = (next.Events.findLast((e) => e.Failed) || next.Events.at(-1))?.Cursor || '';
  }
  if (!state.id) selectMatch(next.Items, state, true);
  return { ...ui, trace, state };
}

export function restoreSelection(capture, params, saved) {
  const stream = params.get('stream');
  if (params.has('id') && (!stream || stream !== capture.Stream)) return null;
  let ui = blankView();
  if (!capture.Events.length) ui.mode = 'state';
  if (saved?.ui && saved.stream === capture.Stream) ui = { ...ui, ...saved.ui };
  else if (params.get('id')) {
    ui.mode = ['overview', 'state'].includes(params.get('view')) ? params.get('view') : 'trace';
    ui[ui.mode].id = params.get('id');
  }
  return refreshSelection(ui, capture);
}

export function liveSelection(next) {
  const ui = blankView();
  // On close, keep the final command in focus. The host record is still selectable.
  const finalCommand = next.Closed && next.Events.findLast((e) => !e.Host);
  ui.trace.id = (finalCommand || next.Events.at(-1))?.Cursor || '';
  return ui;
}
