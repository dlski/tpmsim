import {
  node,
  button,
  text,
  section,
  number,
  operation,
  tone,
  result,
  link,
  identity,
  timeKnown,
  gap,
} from './ui.js';
import { facts, tcg } from './details.js';
import * as AuditTimeline from './timeline.js';

function lines(values) {
  return values.map((value) => node('div', 'line', value));
}
export function eventDetail(detail, e, capture, { currentTab, selectTab, navigate, followLifetime }) {
  detail.replaceChildren(
    identity(
      operation(e),
      result(e),
      number(e.Cursor) + ' · ' + (e.Host ? 'Lifecycle' : 'TPM command'),
      tone(e),
    ),
  );
  const tabs = node('div', 'tabs');
  if (!e.Host) {
    for (const [key, label] of [
      ['overview', 'Summary'],
      ['fields', 'Request & response'],
    ]) {
      const b = button(label, '', () => {
        selectTab(key);
        detail.querySelector('[aria-pressed=true]').focus();
      });
      b.setAttribute('aria-pressed', String(currentTab === key));
      tabs.append(b);
    }
    detail.append(tabs);
  }
  const prev = capture.Events[capture.Events.indexOf(e) - 1];
  const delta = gap(prev, e);
  const times = [];
  if (timeKnown(e)) {
    times.push('Start ' + AuditTimeline.offset(e.StartNS));
    if (!e.Host) times.push('Dispatch ' + AuditTimeline.span(e.DurationNS));
    if (delta !== null && delta >= 0)
      times.push('Gap after ' + number(prev.Cursor) + ' · ' + AuditTimeline.span(delta));
  } else if (capture.Events.some(timeKnown)) times.push('Host timing unavailable');
  if (times.length) detail.append(node('div', 'times', ...times.map((x) => text(x))));
  if (e.Truncated)
    detail.append(node('p', 'warning', 'Record truncated. Some fields and effects may be missing.'));
  if (e.Failed) detail.append(node('div', 'error', e.Result + ' · ' + e.RC));
  if (e.Reason) detail.append(node('p', 'story', e.Reason));
  if (e.Faults?.length) detail.append(section('Injected faults', ...lines(e.Faults)));
  if (currentTab === 'fields' && !e.Host) {
    detail.append(
      section(
        'Request',
        facts([
          ['Command code', e.Code || 'Unavailable'],
          ['Frame length', e.RequestLen + ' bytes'],
          ['Sequence', e.Seq === '0' ? 'Unassigned' : e.Seq],
        ]),
      ),
    );
    if (e.Handles?.length) detail.append(section('Handles', ...lines(e.Handles)));
    if (e.Sessions?.length) detail.append(section('Authorization sessions', ...lines(e.Sessions)));
    detail.append(
      section(
        'Response',
        facts([
          ['Response code', e.Result + ' · ' + e.RC],
          ['Frame length', e.ResponseLen + ' bytes'],
        ]),
      ),
      node(
        'p',
        'caption',
        'The trace retains public summaries. Command parameters and response payloads are unavailable.',
      ),
    );
  } else {
    if (!e.Host)
      detail.append(
        section(
          'Recorded effects',
          ...(e.Effects?.length ? lines(e.Effects) : [text('No effect recorded', 'caption')]),
        ),
      );
    detail.append(facts([['TPM clock', e.Clock + ' ms']]));
    if (e.Failed && e.Refs.length) {
      // Shared lifetimes or addresses show context, never proof of causation.
      const prior = capture.Events.slice(0, capture.Events.indexOf(e))
        .filter((x) => x.Effects?.length && x.Refs.some((ref) => e.Refs.includes(ref)))
        .slice(-3);
      if (prior.length)
        detail.append(
          section(
            'Earlier changes with a shared reference',
            ...prior.map((x) =>
              button(number(x.Cursor) + '  ' + operation(x) + ' · ' + x.Effects[0] + ' →', 'jump', () =>
                navigate('trace', x.Cursor),
              ),
            ),
          ),
        );
    }
    if (e.Refs.length) {
      const refs = e.Refs.map((id) => {
        const item = capture.Items.find((x) => x.ID === id);
        if (!item && /^L[0-9]+$/.test(id)) {
          return button(
            'Lifetime ' + id + ' · Absent from current snapshot · Show trace →',
            'jump',
            () => followLifetime(id),
          );
        }
        if (!item) return node('div', 'line', id + ' · Absent from current snapshot');
        return button(
          [item.Title, item.Address, item.Life].filter(Boolean).join(' · ') + ' →',
          'jump',
          () => navigate('state', id),
        );
      });
      detail.append(section('Related resources at ' + number(capture.Cursor), ...refs));
    }
  }
  const links = node(
    'div',
    'sources',
    link(
      'Command record · classic viewer ↗',
      '/commands/' + e.Cursor + '?stream=' + encodeURIComponent(capture.Stream),
    ),
  );
  if (e.Reference)
    links.append(tcg(3, e.Reference.Page, '§' + e.Reference.Clause + ' · Table ' + e.Reference.Table));
  detail.append(links);
}
