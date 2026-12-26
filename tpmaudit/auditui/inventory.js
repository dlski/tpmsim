import {
  node,
  button,
  text,
  section,
  number,
  operation,
  tone,
  result,
  bankCode,
  identity,
  eventJump,
  resourceLabels,
} from './ui.js';
import { fact, facts, publicDetails, stateReferences } from './details.js';
import { attributeDetail } from './attributes.js';

export function renderOverview(root, snapshot, navigate) {
  const items = snapshot.Items || [];
  const events = snapshot.Events || [];
  const device = items.find((item) => item.ID === 'device') || {};
  const resources = Object.entries(resourceLabels).map(([kind, label]) => {
    const rows = items.filter((item) => item.Kind === kind);
    const open = button('', 'ov-resource', () => navigate('state', rows[0]?.ID));
    const banks = kind === 'pcr' ? new Set(rows.map((row) => row.PCR.Bank)).size : 0;
    const count = banks
      ? rows.length + ' in ' + banks + (banks === 1 ? ' bank' : ' banks')
      : rows.length;
    open.append(text(label, 'ov-label'), text(count, 'ov-count'));
    open.disabled = !rows.length;
    const entry = node('div', 'ov-group', open);
    if (kind === 'nv') {
      const eks = rows.filter((item) => item.ProvisionedEK);
      if (eks.length)
        entry.append(
          node(
            'div',
            'ov-eks',
            ...eks.map((item) => button(item.Title, 'ov-ek', () => navigate('state', item.ID))),
          ),
        );
    }
    return entry;
  });
  const commandsOnly = events.filter((event) => !event.Host);
  const refused = commandsOnly.filter((event) => event.Failed).length;
  const recent = commandsOnly.slice(-4).reverse();
  const lastRefusal = commandsOnly.findLast((event) => event.Failed);
  if (lastRefusal && !recent.includes(lastRefusal)) recent.push(lastRefusal);
  const commands = recent.map((event) => {
    const row = button('', 'ov-command', () => navigate('trace', event.Cursor));
    row.append(
      text(number(event.Cursor), 'mono'),
      text(operation(event), 'ov-op'),
      text(result(event), 'tag ' + tone(event)),
    );
    return row;
  });
  const commandList = !snapshot.Tracing
    ? text('Tracing off for this capture', 'ov-empty')
    : !commandsOnly.length
      ? text('No commands in this capture', 'ov-empty')
      : node('div', 'ov-commands', ...commands);
  const left = node(
    'section',
    'panel ov-panel',
    node(
      'div',
      'ov-section',
      node('div', 'ov-title', node('h2', '', 'Resources')),
      node('div', 'ov-groups', ...resources),
    ),
    node(
      'div',
      'ov-section',
      node(
        'div',
        'ov-title',
        node('h2', '', 'Recent commands'),
        node(
          'div',
          'ov-meta',
          text(commandsOnly.length + (commandsOnly.length === 1 ? ' command' : ' commands'), 'caption'),
          text(refused + ' refused', refused ? 'caption bad' : 'caption'),
        ),
      ),
      commandList,
    ),
  );
  const right = node(
    'section',
    'panel ov-panel',
    node('div', 'ov-title', node('h2', '', 'Device'), text(device.Status || 'Unknown', 'tag neutral')),
    node('p', 'story', device.Summary || ''),
    text(snapshot.Tracing ? 'Snapshot at ' + number(snapshot.Cursor) : 'Tracing disabled', 'caption'),
    deviceFacts(device),
  );
  root.replaceChildren(node('div', 'ov-grid', left, right));
}

// The index stays fixed while comparing banks. Only effects that identify
// this exact bank and index belong to the selected register's history.
function pcrDetail(detail, item, events, capture, navigate) {
  const index = item.PCR.Index;
  const peers = capture.Items.filter((row) => row.PCR?.Index === index);
  const title = node(
    'div',
    'identity',
    node('h2', '', 'PCR ' + index + ' · ' + item.PCR.Algorithm),
    text('At ' + number(capture.Cursor), 'caption'),
  );
  const banks = node('div', 'pcr-values');
  for (const row of peers) {
    const active = item.ID === row.ID;
    const value = row.PCR.Value;
    const select = button(row.PCR.Algorithm, 'bank-link', () => {
      if (active) return;
      const scroll = detail.scrollTop;
      navigate('state', row.ID);
      detail.scrollTop = scroll;
      detail.querySelector('.bank-link[aria-pressed=true]').focus({ preventScroll: true });
    });
    select.setAttribute('aria-pressed', String(active));
    select.setAttribute('aria-label', 'Inspect ' + row.Title);
    const label = node('span', 'bank-heading', select, text(bankCode(row.PCR), 'mono'));
    banks.append(node('dl', 'facts bank-value', fact(row.Title, value, label)));
  }
  const changes = section('Recorded changes · ' + item.PCR.Algorithm + ' PCR ' + index);
  for (const e of events) changes.append(eventJump(e, navigate));
  if (!events.length)
    changes.append(
      text(
        capture.Tracing
          ? 'No change recorded for this register in the trace window.'
          : 'Tracing is off.',
        'caption',
      ),
    );
  detail.replaceChildren(title, banks, changes, stateReferences(item));
}

function deviceFacts(item) {
  const groups = node('div', 'device-groups');
  for (const group of item.DeviceGroups || []) {
    const dl = node('dl', 'device-facts');
    for (const [label, value] of group.Facts) {
      const field = node('div', '', node('dt', '', label), node('dd', '', value));
      if (['Hierarchies', 'Profile'].includes(group.Title) && (value === 'On' || value === 'Off'))
        field.lastChild.className = 'device-' + value.toLowerCase();
      if (label === 'NV_Read offset past end') {
        field.className = 'device-wide';
        field.title = 'Response when the offset exceeds the size of an initialized ordinary NV index.';
      }
      if (label === 'Firmware') field.className = 'device-wide';
      dl.append(field);
    }
    groups.append(section(group.Title, dl));
  }
  return groups;
}

function policyComparison(item, capture, navigate) {
  const panel = section('Policy digest comparison · ' + number(capture.Cursor));
  if (item.ID === 'device') panel.append(facts([['PCR authorization policy', item.Policy.Digest]]));
  if (!item.Policy.Sessions?.length) {
    panel.append(text('No policy or trial sessions are loaded.', 'caption'));
    return panel;
  }
  panel.append(
    text(
      'Matching digests alone do not grant access. A trial session cannot authorize a command.',
      'caption',
    ),
  );
  for (const result of item.Policy.Sessions) {
    const session = capture.Items.find((row) => row.ID === result.ID);
    const label = [
      result.Equal ? 'Digest matches' : 'Different digest',
      result.Trial ? 'Trial' : 'Policy',
      session.Address,
      session.Life,
    ]
      .filter(Boolean)
      .join(' · ');
    panel.append(button(label + ' →', 'jump', () => navigate('state', session.ID)));
  }
  return panel;
}

export function stateDetail(detail, item, capture, actions) {
  const { navigate } = actions;
  const events = capture.Events.filter((e) => e.Refs.includes(item.ID));
  const comparison = item.Policy && policyComparison(item, capture, navigate);
  if (item.Attributes) return attributeDetail(detail, item, events, actions, comparison);
  if (item.PCR) return pcrDetail(detail, item, events, capture, navigate);
  detail.replaceChildren(
    identity(item.Title, item.Status, [item.Address, item.Life].filter(Boolean).join(' · ')),
    node('p', 'story', item.Summary),
    text('Current snapshot at ' + number(capture.Cursor), 'caption'),
  );
  if (item.ID === 'device') {
    if (comparison) detail.append(comparison);
    detail.append(deviceFacts(item));
    if (item.Algorithms?.length)
      detail.append(
        node(
          'details',
          'field-guide',
          node('summary', '', 'Enabled algorithms (' + item.Algorithms.length + ')'),
          facts(item.Algorithms),
        ),
      );
  } else {
    if (events.length) {
      const history = section('This lifetime', ...events.map((e) => eventJump(e, navigate)));
      detail.append(history);
    } else detail.append(node('p', 'caption', 'No linked events in this trace window.'));
    detail.append(publicDetails(item));
  }
  detail.append(stateReferences(item));
}
