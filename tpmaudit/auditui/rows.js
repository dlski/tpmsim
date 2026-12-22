import { node, button, text, number, operation, tone, result, bankCode, timeKnown, gap } from './ui.js';
import * as AuditTimeline from './timeline.js';

export const idOf = (row) => row.Cursor ?? row.ID;

export function matchesRow(row, v, state) {
  if (v.refused && !row.Failed) return false;
  if (!v.q.trim()) return true;
  // Keep the index exact. A search for PCR 1 should not include PCR 10.
  const query = state ? v.q.replace(/\bpcr\s*(\d+)\b/gi, 'pcr$1') : v.q;
  const fields = state
    ? [
        row.Address,
        row.Group,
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
      if (state && /^pcr\d+$/.test(term)) return row.PCR?.Index === Number(term.slice(3));
      if (row.PCR) term = term.replace(/^tpm_alg_/, '');
      if (/^#\d+$/.test(term)) return row.Cursor === term.slice(1).replace(/^0+(?=\d)/, '');
      if (/^l\d+$/.test(term)) return (row.Refs || [row.Life]).includes(term.toUpperCase());
      const code = /^(?:(cc|rc):)?0x([a-f0-9]+)$/.exec(term);
      if (code) {
        const target = parseInt(code[2], 16);
        if (code[1])
          return [code[1] === 'cc' ? row.Code : row.RC].some((x) => x && Number(x) === target);
        return (hay.match(/0x[0-9a-f]+/g) || []).some((x) => Number(x) === target);
      }
      return hay.includes(term.replace(/^tpm2_/, ''));
    });
}

// The projection is ordered by (bank, index). Render only indices in this
// capture, including sparse banks and filtered subsets.
function bankGrid(fragment, pcr) {
  const title = node('h4', 'bank-name', pcr.Algorithm, text(bankCode(pcr), 'mono'));
  const grid = node('div', 'indices');
  const bank = node('section', 'pcr-bank', title, grid);
  bank.setAttribute('aria-label', pcr.Algorithm + ' PCR bank');
  fragment.append(bank);
  return grid;
}

// Bank rows wrap with the viewport. Find the nearest column in the next
// visual row, even when a search leaves only one index per bank.
export function verticalPCRIndex(rows, cell, forward) {
  const buttons = Array.from(rows.querySelectorAll('button'));
  const current = buttons.indexOf(cell);
  const rect = cell.getBoundingClientRect();
  const step = forward ? 1 : -1;
  let best = current,
    top,
    distance = Infinity;
  for (let i = current + step; buttons[i]; i += step) {
    const candidate = buttons[i].getBoundingClientRect();
    if (candidate.top === rect.top) continue;
    if (top !== undefined && candidate.top !== top) break;
    top = candidate.top;
    const dx = Math.abs(candidate.left - rect.left);
    if (dx < distance) {
      best = i;
      distance = dx;
    }
  }
  return best;
}

export function renderRows(rows, visible, { mode, id, events, livePage, navigate }) {
  const state = mode === 'state';
  const scroll = rows.scrollTop;
  const fragment = document.createDocumentFragment();
  // Regular client pacing is already visible on the axis and in the inspector.
  // Reserve extra rows for longer gaps during live monitoring.
  const gapThreshold = livePage ? 5e9 : 5e8;
  const recorded = new Set(state ? events.flatMap((e) => e.Refs) : []);
  const selectedPCR = visible.find((row) => row.PCR && row.ID === id)?.PCR;
  let prev,
    grid,
    group = fragment;
  for (const row of visible) {
    if (state) {
      if (prev?.Group !== row.Group) {
        const heading = node('h3', 'group', row.PCR ? 'PCR banks' : row.Group);
        if (row.PCR && visible.some((x) => x.PCR && recorded.has(x.ID))) {
          heading.append(text('Change in trace', 'bank-legend'));
        }
        group = node('section', 'resource-group', heading);
        fragment.append(group);
      }
    } else if (prev) {
      const skipped = BigInt(row.Cursor) - BigInt(prev.Cursor) - 1n;
      const duration = gap(prev, row);
      if (skipped > 0n || duration >= gapThreshold)
        fragment.append(
          node(
            'div',
            'gap',
            skipped > 0n
              ? skipped + ' filtered event' + (skipped === 1n ? '' : 's')
              : AuditTimeline.span(duration) + ' without a recorded exchange',
          ),
        );
    }
    const selected = idOf(row) === id;
    const b = button('', 'record', () => navigate(mode, idOf(row)));
    b.tabIndex = selected ? 0 : -1;
    if (selected) b.setAttribute('aria-current', 'true');
    if (row.PCR) {
      if (prev?.PCR?.Bank !== row.PCR.Bank) grid = bankGrid(group, row.PCR);
      const marked = recorded.has(row.ID);
      b.className = 'pcr-index' + (marked ? ' recorded' : '');
      if (row.PCR.Index === selectedPCR?.Index) b.classList.add('same-index');
      b.textContent = row.PCR.Index;
      b.title = row.Title + (marked ? ' · Change in trace' : '');
      b.setAttribute('aria-label', b.title);
      grid.append(b);
      prev = row;
      continue;
    }
    if (state) {
      b.classList.add('resource');
      b.append(
        text(row.Title, 'name'),
        text([row.Address, row.Life].filter(Boolean).join(' · '), 'mono'),
        text(row.Status, 'status'),
      );
    } else {
      b.classList.add('grid');
      const sub =
        row.Effects?.[0] ||
        row.Handles?.join(' · ') ||
        row.Code ||
        (row.Host ? 'Lifecycle' : 'Command frame');
      const when = timeKnown(row) ? AuditTimeline.offset(row.StartNS) : '';
      b.append(
        node('span', 'mono', number(row.Cursor), node('small', '', when)),
        node('span', 'name', operation(row), node('small', '', sub)),
        text(result(row), tone(row)),
        text(timeKnown(row) && !row.Host ? AuditTimeline.span(row.DurationNS) : '—', 'duration'),
      );
    }
    group.append(b);
    prev = row;
  }
  if (!visible.length)
    fragment.append(
      node('p', 'empty', state || events.length ? 'No matching records' : 'No recorded events'),
    );
  rows.replaceChildren(fragment);
  if (!rows.querySelector('[aria-current]') && rows.querySelector('button'))
    rows.querySelector('button').tabIndex = 0;
  rows.scrollTop = scroll;
}
