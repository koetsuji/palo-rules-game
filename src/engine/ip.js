// IPv4 helpers. Every address set in the simulator is a list of [low, high] integer ranges.

export const isIp = (s) =>
  /^(\d{1,3})(\.\d{1,3}){3}$/.test(s || '') && s.split('.').every((o) => Number(o) <= 255);

export const toInt = (ip) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);

export const toIp = (n) =>
  [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

export const isCidr = (s) => {
  const [ip, bits, extra] = (s || '').split('/');
  return extra === undefined && isIp(ip) && /^\d{1,2}$/.test(bits || '') && Number(bits) <= 32;
};

export const isRange = (s) => {
  const [a, b, extra] = (s || '').split('-');
  return extra === undefined && isIp(a) && isIp(b) && toInt(a) <= toInt(b);
};

export const cidr = (s) => {
  const [ip, bits = '32'] = s.split('/');
  const size = 2 ** (32 - Number(bits));
  const lo = Math.floor(toInt(ip) / size) * size;
  return { ip, bits: Number(bits), lo, hi: lo + size - 1 };
};

export const network = (s) => {
  const c = cidr(s);
  return `${toIp(c.lo)}/${c.bits}`;
};

export const ANY = [[0, 2 ** 32 - 1]];

// "10.0.0.1", "10.0.0.0/8" or "10.0.0.1-10.0.0.9"; null when it is not an address
export const literalRanges = (s) => {
  if (isIp(s)) return [[toInt(s), toInt(s)]];
  if (isCidr(s)) {
    const c = cidr(s);
    return [[c.lo, c.hi]];
  }
  if (isRange(s)) {
    const [a, b] = s.split('-');
    return [[toInt(a), toInt(b)]];
  }
  return null;
};

export const inRanges = (ip, ranges) => {
  const n = toInt(ip);
  return ranges.some(([lo, hi]) => n >= lo && n <= hi);
};

export const inCidr = (ip, net) => inRanges(ip, literalRanges(net));

const merge = (ranges) => {
  const out = [];
  [...ranges].sort((a, b) => a[0] - b[0]).forEach(([lo, hi]) => {
    const last = out[out.length - 1];
    if (last && lo <= last[1] + 1) last[1] = Math.max(last[1], hi);
    else out.push([lo, hi]);
  });
  return out;
};

export const invert = (ranges) => {
  const out = [];
  let next = 0;
  merge(ranges).forEach(([lo, hi]) => {
    if (lo > next) out.push([next, lo - 1]);
    next = hi + 1;
  });
  if (next <= 2 ** 32 - 1) out.push([next, 2 ** 32 - 1]);
  return out;
};

export const covers = (big, small) => {
  const m = merge(big);
  return small.every(([lo, hi]) => m.some(([a, b]) => a <= lo && hi <= b));
};

const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].map((c) => literalRanges(c)[0]);
export const isPrivate = (ip) => inRanges(ip, PRIVATE);
