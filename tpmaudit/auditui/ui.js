// Shared, text-only DOM helpers and labels. Capture values never become HTML.
export const resourceLabels = {
  object: 'Keys & objects',
  session: 'Sessions',
  nv: 'NV indices',
  pcr: 'PCRs',
};

const number = (cursor) => '#' + String(cursor).padStart(3, '0');
const node = (tag, cls, ...children) => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  el.append(...children);
  return el;
};
const text = (value, cls = '') => node('span', cls, value);
const button = (label, cls, fn) => {
  const el = node('button', cls, label);
  el.addEventListener('click', fn);
  return el;
};
const link = (label, path) => {
  const a = node('a', '', label);
  a.href = path;
  return a;
};
const timeKnown = (e) => Number.isSafeInteger(e?.StartNS) && Number.isSafeInteger(e.DurationNS);
const operation = (e) => e.Name.replace(/^TPM2_/, '');
const bankCode = (pcr) => '0x' + pcr.Bank.toString(16).toUpperCase().padStart(4, '0');
const result = (e) => (e.Host ? 'Host' : e.Failed ? 'Refused' : 'Success');
const tone = (e) => (e.Host ? 'neutral' : e.Failed ? 'bad' : 'good');
const gap = (prev, e) =>
  timeKnown(prev) && timeKnown(e) ? e.StartNS - prev.StartNS - prev.DurationNS : null;

function section(title, ...children) {
  return node('section', 'section', node('h3', '', title), ...children);
}
function identity(title, status, label, cls = 'neutral') {
  return node(
    'div',
    'identity',
    node('div', '', node('h2', '', title), text(label, 'caption')),
    text(status, 'tag ' + cls),
  );
}

export function eventJump(e, navigate) {
  return button(number(e.Cursor) + '  ' + operation(e) + ' · ' + result(e) + '  →', 'jump', () =>
    navigate('trace', e.Cursor),
  );
}
export {
  number,
  node,
  text,
  button,
  link,
  timeKnown,
  operation,
  bankCode,
  result,
  tone,
  gap,
  section,
  identity,
};
