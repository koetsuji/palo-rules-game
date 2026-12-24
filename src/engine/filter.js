// Traffic log filter: ( addr.src in 10.0.0.0/8 ) and ( app eq ssh )
import { literalRanges, inRanges, isIp } from './ip.js';
import { tr } from '../i18n.js';

const FIELDS = {
  'addr.src': (r) => [r.src], 'addr.dst': (r) => [r.dst], addr: (r) => [r.src, r.dst], 'natsrc': (r) => [r.natSrc],
  'zone.src': (r) => [r.from], 'zone.dst': (r) => [r.to], zone: (r) => [r.from, r.to],
  'port.dst': (r) => [r.dport], 'port.src': (r) => [r.sport], proto: (r) => [r.proto], app: (r) => [r.app], action: (r) => [r.action], rule: (r) => [r.rule],
  'user.src': (r) => [r.user], session_end_reason: (r) => [r.end], vsys: (r) => [r.vsys], type: (r) => [r.type],
};
export const FILTER_FIELDS = Object.keys(FIELDS);

const cmp = (op, values, want) => {
  const net = literalRanges(want);
  const eq = (v) => {
    const s = String(v ?? '');
    if (net && isIp(s)) return inRanges(s, net);
    return s.toLowerCase() === want.toLowerCase();
  };
  const has = (v) => String(v ?? '').toLowerCase().includes(want.toLowerCase());
  if (op === 'eq' || op === 'in') return values.some(eq);
  if (op === 'neq' || op === 'notin') return !values.some(eq);
  if (op === 'contains') return values.some(has);
  return null;
};

export function parseFilter(text) {
  const src = (text || '').trim();
  if (!src) return { test: () => true };
  const t = src.match(/\(|\)|'[^']*'|"[^"]*"|[^\s()]+/g) || [];
  let i = 0;
  const fail = (m) => {
    throw new Error(m);
  };
  const word = () => (t[i++] || fail(tr`The filter stops too early`)).replace(/^['"]|['"]$/g, '');
  const factor = () => {
    if ((t[i] || '').toLowerCase() === 'not') {
      i++;
      const f = factor();
      return (r) => !f(r);
    }
    if (t[i] === '(') {
      i++;
      const f = expr();
      if (t[i++] !== ')') fail(tr`A closing bracket is missing`);
      return f;
    }
    const field = word().toLowerCase();
    if (!FIELDS[field]) fail(tr`Unknown field "${field}"`);
    const op = word().toLowerCase();
    if (!['eq', 'neq', 'in', 'notin', 'contains'].includes(op)) fail(tr`Unknown operator "${op}"`);
    const want = word();
    return (r) => cmp(op, FIELDS[field](r), want);
  };
  const chain = (next, kw, join) => () => {
    let f = next();
    while ((t[i] || '').toLowerCase() === kw) {
      i++;
      const a = f;
      const b = next();
      f = join(a, b);
    }
    return f;
  };
  const term = chain(factor, 'and', (a, b) => (r) => a(r) && b(r));
  const expr = chain(term, 'or', (a, b) => (r) => a(r) || b(r));
  try {
    const f = expr();
    if (i < t.length) fail(tr`Unexpected "${t[i]}"`);
    return { test: f };
  } catch (e) {
    return { error: e.message, test: () => true };
  }
}
