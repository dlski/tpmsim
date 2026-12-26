import { node, button, text, section, number, identity, eventJump } from './ui.js';
import { tcg, publicDetails, stateReferences } from './details.js';

function bitLine(mask, bit) {
  const raw = String(mask).trim();
  const bits = (parseInt(raw, 16) >>> 0).toString(2).padStart(32, '0');
  const grouped = bits.replace(/(.{4})/g, '$1 ').trim();
  const selected = 31 - Number(bit);
  const digits = [...bits].map((digit, i) =>
    text(digit, i === selected ? 'bit-line__bit bit-line__bit--selected' : 'bit-line__bit'),
  );
  const nibbleAt = (start) => node('span', 'bit-line__nibble', ...digits.slice(start, start + 4));
  const halfAt = (start) =>
    node('span', 'bit-line__half', ...Array.from({ length: 4 }, (_, i) => nibbleAt(start + i * 4)));
  const line = node('div', 'bit-line', halfAt(0), halfAt(16));
  line.setAttribute('role', 'img');
  line.setAttribute(
    'aria-label',
    `${raw} 32-bit mask, bit ${bit} selected, value ${bits[selected]}, bits 31 to 0 ${grouped}`,
  );
  return line;
}

// Keep the same rows in the same positions across keys. The state belongs
// to the snapshot. Expanding a row never changes any TPM attribute.
const keyGroups = [
  ['Use', [18, 17, 16, 19]],
  ['Access', [6, 7, 10]],
  ['Origin and movement', [5, 1, 4, 11]],
  ['Lifetime', [2, 8, 9]],
];
const keyLabels = {
  sign: 'Signing',
  encrypt: 'Encryption',
  decrypt: 'Decryption',
  restricted: 'Restricted use',
  x509sign: 'X.509 limit',
  userWithAuth: 'User secret',
  adminWithPolicy: 'Policy-only admin',
  noDA: 'Lockout exemption',
  sensitiveDataOrigin: 'TPM origin',
  fixedTPM: 'Fixed hierarchy',
  fixedParent: 'Fixed parent',
  encryptedDuplication: 'Extra wrapping',
  stClear: 'Discard on clear',
  firmwareLimited: 'Firmware binding',
  svnLimited: 'Version binding',
};

// TCG Part 2 table 249. Bits 4–7 encode one index type, shown in
// Public details. The remaining reserved positions have no On/Off row.
const nvGroups = [
  ['Current state', [29, 28, 11]],
  ['Read access', [16, 17, 18, 19]],
  ['Write access', [0, 1, 2, 3]],
  ['Lock controls', [31, 14, 13, 15]],
  ['Storage and ownership', [12, 26, 27, 30, 10, 25]],
];
const nvLabels = {
  WRITTEN: 'Initialized',
  READLOCKED: 'Read lock',
  WRITELOCKED: 'Write lock',
  PPREAD: 'Platform',
  OWNERREAD: 'Owner',
  AUTHREAD: 'Index secret',
  POLICYREAD: 'Policy',
  PPWRITE: 'Platform',
  OWNERWRITE: 'Owner',
  AUTHWRITE: 'Index secret',
  POLICYWRITE: 'Policy',
  READ_STCLEAR: 'Temporary read lock',
  WRITE_STCLEAR: 'Temporary write lock',
  WRITEDEFINE: 'Lasting write lock',
  GLOBALLOCK: 'Global lock',
  WRITEALL: 'Full writes',
  ORDERLY: 'Deferred save',
  CLEAR_STCLEAR: 'Clear on restart',
  PLATFORMCREATE: 'Platform created',
  POLICY_DELETE: 'Deletion policy',
  NO_DA: 'Lockout exemption',
};

function attributeMatrix(item, state, remember) {
  const attrs = item.Attributes;
  const nv = attrs.Type === 'TPMA_NV';
  const labels = nv ? nvLabels : keyLabels;
  const off = attrs.Off || [];
  const bits = new Map([...attrs.Flags, ...off].map((f) => [f.Bit, f]));
  const enabled = new Set(attrs.Flags.map((f) => f.Bit));
  const matrix = node('div', 'key-matrix');
  const count = attrs.Flags.length + ' on · ' + off.length + ' off';
  const mask = text(attrs.Mask, 'mono');
  const mode = button('Show bits', 'mode', () => {
    state.bits = !state.bits;
    setMode();
    remember();
  });
  function setMode() {
    matrix.classList.toggle('technical', !!state.bits);
    mask.hidden = !state.bits;
    mode.textContent = state.bits ? 'Show effects' : 'Show bits';
  }
  setMode();
  matrix.append(node('div', 'matrix-tools', text(count), mask, mode));
  for (const [title, order] of nv ? nvGroups : keyGroups) {
    const group = node('section', 'matrix-group', node('h3', '', title));
    for (const bit of order) {
      const field = bits.get(bit);
      if (!field) continue;
      const on = enabled.has(bit);
      const indicator = text(on ? 'On' : 'Off', 'switch-state');
      const name = text(labels[field.Name] || field.Name, 'setting');
      const effect = text(field.Help, 'meaning');
      const code = text(field.Name, 'symbol');
      const binary = text('Bit ' + bit + ' = ' + (on ? '1' : '0'), 'binary');
      const summary = node('summary', '', indicator, name, effect, code, binary);
      const decode = node(
        'div',
        'decode',
        node(
          'div',
          'bit-head',
          text(field.Name, 'symbol'),
          text('Bit ' + bit + ' · ' + (on ? '1' : '0'), 'mono'),
        ),
        bitLine(attrs.Mask, bit),
      );
      const note = attrs.Notes?.find((n) => n.Title.split(' + ').includes(field.Name));
      if (note) decode.append(node('p', '', node('strong', '', note.Title + ' · '), note.Text));
      const row = node('details', on ? 'set' : 'clear', summary, decode);
      row.name = 'object-bit';
      group.append(row);
    }
    matrix.append(group);
  }
  const ref = nv ? tcg(2, 207, '§13.4 · Table 249') : tcg(2, 95, '§8.3 · Table 37');
  matrix.append(node('div', 'attribute-tools', text(attrs.Type + ' · ' + attrs.Mask, 'mono'), ref));
  return matrix;
}

function keyIdentity(item, events) {
  const label = [item.Address, item.Life, item.Scheme].filter(Boolean).join(' · ');
  const info = identity(item.Title, item.Status, label);
  // Only say a key was used when the trace identifies that lifetime in
  // the command's signing slot. A set sign bit alone cannot show usage.
  const quote = events.findLast((e) => item.Life && e.QuoteSigner === item.Life);
  const context = item.Manufactured
    ? 'This is the manufactured public area. A loaded instance has its own handle and activity.'
    : item.External
      ? 'Only the public part is loaded. These flags describe the key.'
      : quote
        ? 'This key signed the quote at ' + number(quote.Cursor) + '.'
        : item.Attributes.Notes?.[0]?.Text || 'These settings describe how the TPM can use this object.';
  return [info, context];
}

function nvIdentity(item) {
  const info = identity(item.Title, item.Status, item.Address + ' · ' + item.Summary);
  const flags = new Set(item.Attributes.Flags.map((f) => f.Name));
  const reads = ['PPREAD', 'OWNERREAD', 'AUTHREAD', 'POLICYREAD'];
  const writes = ['PPWRITE', 'OWNERWRITE', 'AUTHWRITE', 'POLICYWRITE'];
  const paths = (names) =>
    names.filter((name) => flags.has(name)).map((name) => nvLabels[name].toLowerCase());
  const read = flags.has('READLOCKED')
    ? 'Locked'
    : !flags.has('WRITTEN')
      ? 'No data yet'
      : paths(reads).join(', ') || 'No read path';
  const write = flags.has('WRITELOCKED') ? 'Locked' : paths(writes).join(', ') || 'No write path';
  return [
    info,
    node(
      'span',
      'nv-access',
      node('span', '', node('strong', '', 'Read'), read),
      node('span', '', node('strong', '', 'Write'), write),
    ),
  ];
}

export function attributeDetail(detail, item, events, { state, navigate, remember }, comparison) {
  const nv = item.Attributes.Type === 'TPMA_NV';
  const [info, context] = nv ? nvIdentity(item) : keyIdentity(item, events);
  const tabs = node('div', 'tabs key-tabs');
  const body = node('div', 'key-body');
  /** @type {Array<[string, string, () => HTMLElement]>} */
  const sections = [
    ['attributes', 'Attributes', () => attributeMatrix(item, state, remember)],
    [
      'public',
      'Public details',
      () => {
        const panel = node('div', '', publicDetails(item));
        if (item.Certificate)
          panel.append(
            button('Open provisioned EK certificate slot →', 'jump', () =>
              navigate('state', item.Certificate),
            ),
          );
        if (comparison) panel.append(comparison);
        panel.append(stateReferences(item));
        return panel;
      },
    ],
  ];
  if (!item.Manufactured)
    sections.push([
      'activity',
      'Activity (' + events.length + ')',
      () => {
        const content = section(nv ? 'History at this NV address' : 'This lifetime');
        if (nv && events.length)
          content.append(
            node(
              'p',
              'caption',
              'This address can be reused. Earlier commands may refer to a previous definition.',
            ),
          );
        if (!events.length) content.append(text('No linked events in this trace window.', 'caption'));
        for (const e of events) content.append(eventJump(e, navigate));
        return content;
      },
    ]);
  function select(key) {
    state.inspectorTab = key;
    for (const tab of tabs.children) tab.setAttribute('aria-pressed', String(tab.dataset.key === key));
    body.replaceChildren(sections.find(([id]) => id === key)[2]());
  }
  for (const [key, title] of sections) {
    const tab = button(title, '', () => {
      select(key);
      remember();
    });
    tab.dataset.key = key;
    tabs.append(tab);
  }
  detail.replaceChildren(info, node('p', 'key-context', context), tabs, body);
  select(sections.some(([id]) => id === state.inspectorTab) ? state.inspectorTab : 'attributes');
}
