import { node, button, link, text, section } from './ui.js';
// Static destinations only. No observer data is sent with a reference.
const tcgBooks = {
  1: 'https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_1_Architecture_Version_185_pub_2a3392dc49.pdf',
  2: 'https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_2_Structures_Version_185_pub_c0a962a931.pdf',
  3: 'https://cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf',
};
function tcg(part, page, description) {
  const ref = link('TCG Part ' + part + ' ' + description + ' ↗', tcgBooks[part] + '#page=' + page);
  ref.title = 'TPM 2.0 Library v185 · Part ' + part + ' · PDF page ' + page;
  ref.target = '_blank';
  ref.rel = 'noopener noreferrer';
  return ref;
}

function stateReferences(item) {
  const refs = node('div', 'sources');
  if (item.PCR) refs.append(tcg(1, 59, '§8.6.2 · PCR banks'), tcg(2, 142, '§10.5.2 · Selection'));
  else if (item.Attributes?.Type === 'TPMA_OBJECT') {
    refs.append(
      tcg(2, 198, '§12.2.4 · Public area'),
      tcg(1, 89, '§13 · Names'),
      tcg(1, 196, '§23.5 · Qualified Name'),
    );
  } else if (item.Attributes?.Type === 'TPMA_NV')
    refs.append(tcg(2, 205, '§13.2 · Index types'), tcg(2, 211, '§13.6 · NV public area'));
  else if (item.Group === 'Sessions')
    refs.append(tcg(1, 114, '§16.5 · Sessions'), tcg(1, 219, '§27.5 · Saved contexts'));
  else if (item.ID === 'device') refs.append(tcg(1, 38, '§8.2 · Command processing'));
  return refs;
}

function copyControl(name, raw, value) {
  let reset;
  const control = button('Copy', 'copy', async () => {
    clearTimeout(reset);
    try {
      await navigator.clipboard.writeText(raw);
      control.textContent = 'Copied';
      control.classList.add('copied');
    } catch {
      // A grid selection may insert tabs or newlines. Offer one raw text
      // node for manual copy when clipboard permission is unavailable.
      if (value.classList.contains('manual')) {
        window.getSelection().selectAllChildren(value);
        return;
      }
      const chunks = Array.from(value.childNodes);
      value.textContent = raw;
      value.classList.add('manual');
      control.addEventListener(
        'blur',
        () => {
          value.classList.remove('manual');
          value.replaceChildren(...chunks);
        },
        { once: true },
      );
      control.focus({ preventScroll: true });
      window.getSelection().selectAllChildren(value);
      control.textContent = 'Selected';
      control.title = 'Press Ctrl+C or ⌘C to copy';
    }
    reset = setTimeout(() => {
      control.textContent = 'Copy';
      control.classList.remove('copied');
      control.title = 'Copy ' + name;
    }, 2000);
  });
  control.title = 'Copy ' + name;
  control.setAttribute('aria-label', 'Copy ' + name);
  control.setAttribute('aria-live', 'polite');
  return control;
}

function facts(pairs) {
  return node('dl', 'facts', ...pairs.map(([name, value]) => fact(name, value)));
}

// The visible label may be an interactive bank name. Copy always uses
// the register's full name and raw hex, independent of highlighting.
function fact(name, value, label = text(name, 'fact-name')) {
  const match = typeof value === 'string' && /^(?:0[xX])?((?:[0-9a-fA-F]{2}){8,})$/.exec(value);
  if (!match)
    return node('div', 'fact', node('dt', 'fact-label', label), node('dd', 'fact-value', value));

  const digits = match[1];
  // A digest-based Name starts with a two-byte TPM_ALG_ID (Part 1 §13).
  // Only mark the prefix when its algorithm agrees with the digest size.
  const sizes = { '0004': 20, '000b': 32, '000c': 48, '000d': 64, '0012': 32 };
  const named =
    (name === 'Name' || name === 'Qualified name') &&
    sizes[digits.slice(0, 4).toLowerCase()] === digits.length / 2 - 2;
  const prefix = value.slice(0, value.length - digits.length + (named ? 4 : 0));
  const words = node('span', 'hex-words');
  for (let i = named ? 4 : 0; i < digits.length; i += 8) {
    words.append(text(digits.slice(i, i + 8), 'hex-chunk'));
  }
  const valueEl = node('dd', 'fact-value hex-value');
  if (prefix) {
    const tag = text(prefix, 'hex-prefix');
    if (named) tag.title = 'Name algorithm · 0x' + prefix.slice(-4);
    valueEl.append(tag);
  }
  // Preserve line breaks and row height when the selected bank changes.
  if (/^0+$/.test(digits)) valueEl.classList.add('all-zero');
  valueEl.append(words);
  return node(
    'div',
    'fact fact-hex',
    node(
      'dt',
      'fact-label',
      label,
      text(digits.length / 2 + ' bytes', 'fact-meta'),
      copyControl(name, value, valueEl),
    ),
    valueEl,
  );
}

// Show field meanings on request, leaving the values visible by default.
function publicDetails(item) {
  const panel = section('Public details');
  if (item.Attributes?.Type === 'TPMA_OBJECT') {
    const guide = node(
      'details',
      'field-guide',
      node('summary', '', 'Field guide'),
      node(
        'div',
        'explanation',
        node(
          'p',
          '',
          node('strong', '', 'Name and Qualified Name'),
          'The Name identifies the public area. The Qualified Name also incorporates the parent chain. The shaded prefix identifies the hash algorithm. Copy includes that prefix.',
        ),
        node(
          'p',
          '',
          node('strong', '', 'Scheme and symmetric algorithm'),
          'The scheme describes how this key operates. NULL in the symmetric field means no symmetric cipher is specified there.',
        ),
        node(
          'p',
          '',
          node('strong', '', 'Auth policy'),
          'A digest identifies the policy a session must satisfy. None means no policy digest was supplied. Check userWithAuth for other USER authorization options.',
        ),
      ),
    );
    panel.append(guide);
  }
  if (item.Attributes?.Type === 'TPMA_NV') {
    panel.append(
      node(
        'details',
        'field-guide',
        node('summary', '', 'Field guide'),
        node(
          'div',
          'explanation',
          node(
            'p',
            '',
            node('strong', '', 'Index and Name'),
            'The index is a storage address. The Name identifies its public definition, including the attributes. It can change when a lock changes.',
          ),
          node(
            'p',
            '',
            node('strong', '', 'NV type'),
            'Bits 7–4 of TPMA_NV describe the storage type. Ordinary data holds bytes, such as a certificate. A counter holds a number the TPM can increment.',
          ),
          node(
            'p',
            '',
            node('strong', '', 'Auth policy'),
            'A policy digest describes an authorization condition. Check Read access and Write access to see which operations accept policy authorization.',
          ),
        ),
      ),
    );
    panel.append(
      node(
        'p',
        'caption',
        item.ProvisionedEK
          ? 'The simulator provisioned this index for an EK certificate. The capture omits the contents, so it cannot verify the certificate.'
          : 'This capture shows the storage definition and omits the stored data.',
      ),
    );
  }
  panel.append(facts(item.Facts));
  return panel;
}

export { tcg, stateReferences, publicDetails, facts, fact };
