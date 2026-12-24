import { ANY, literalRanges, inRanges, invert } from './ip.js';
import { APPS, PREDEFINED_SERVICES } from './apps.js';

// Objects live in one vsys or in "shared". The vsys copy wins, like on a real multi-vsys box.
export const find = (list, vsys, name) =>
  (list || []).find((o) => o.name === name && o.loc === vsys) ||
  (list || []).find((o) => o.name === name && (o.loc === 'shared' || o.loc === 'predefined'));

export const visible = (list, vsys) => (list || []).filter((o) => o.loc === vsys || o.loc === 'shared');

/* ---------- tags and dynamic groups ---------- */

// 'servers' and ('prod' or 'uat')
export function matchTagFilter(filter, tags) {
  const tokens = (filter || '').match(/\(|\)|'[^']*'|[^\s()']+/g) || [];
  if (!tokens.length) return false;
  let i = 0;
  const factor = () => {
    const t = tokens[i++];
    if (t === '(') {
      const v = expr();
      i++;
      return v;
    }
    return tags.includes((t || '').replace(/^'|'$/g, ''));
  };
  const term = () => {
    let v = factor();
    while ((tokens[i] || '').toLowerCase() === 'and') {
      i++;
      const r = factor();
      v = v && r;
    }
    return v;
  };
  const expr = () => {
    let v = term();
    while ((tokens[i] || '').toLowerCase() === 'or') {
      i++;
      const r = term();
      v = v || r;
    }
    return v;
  };
  return expr();
}

export const groupMembers = (cfg, vsys, group) =>
  group.type === 'dynamic'
    ? visible(cfg.addresses, vsys).filter((o) => matchTagFilter(group.filter, o.tags || [])).map((o) => o.name)
    : group.members || [];

/* ---------- addresses ---------- */

export function addressRanges(cfg, vsys, name, dns = {}, seen = new Set()) {
  if (name === 'any') return ANY;
  const key = `a:${name}`;
  if (seen.has(key)) return [];
  const next = new Set(seen).add(key);
  const obj = find(cfg.addresses, vsys, name);
  if (obj) {
    if (obj.type === 'fqdn') return dns[obj.value] ? literalRanges(dns[obj.value]) : [];
    return literalRanges(obj.value) || [];
  }
  const group = find(cfg.addressGroups, vsys, name);
  if (group) return groupMembers(cfg, vsys, group).flatMap((m) => addressRanges(cfg, vsys, m, dns, next));
  const edl = find(cfg.edls, vsys, name);
  if (edl) return (edl.entries || []).flatMap((e) => literalRanges(e) || []);
  return literalRanges(name) || [];
}

export const rangesOf = (cfg, vsys, names, negate, dns) => {
  const r = (names || []).flatMap((n) => addressRanges(cfg, vsys, n, dns));
  return negate ? invert(r) : r;
};

export const addressExists = (cfg, vsys, name) =>
  name === 'any' ||
  !!find(cfg.addresses, vsys, name) ||
  !!find(cfg.addressGroups, vsys, name) ||
  !!find(cfg.edls, vsys, name) ||
  !!literalRanges(name);

export const matchAddress = (cfg, vsys, names, negate, ip, dns) =>
  inRanges(ip, rangesOf(cfg, vsys, names, negate, dns));

/* ---------- applications ---------- */

export const allApps = (cfg, vsys) => [...visible(cfg.apps, vsys), ...APPS];
export const appInfo = (cfg, vsys, name) => find(cfg.apps, vsys, name) || APPS.find((x) => x.name === name);

export function expandApps(cfg, vsys, names, seen = new Set()) {
  return (names || []).flatMap((n) => {
    if (seen.has(n)) return [];
    const next = new Set(seen).add(n);
    const g = find(cfg.appGroups, vsys, n);
    if (g) return expandApps(cfg, vsys, g.members, next);
    const f = find(cfg.appFilters, vsys, n);
    if (f)
      return allApps(cfg, vsys)
        .filter((x) => (!f.categories.length || f.categories.includes(x.category)) && (!f.risks.length || f.risks.includes(String(x.risk))))
        .map((x) => x.name);
    return [n];
  });
}

export const appExists = (cfg, vsys, name) =>
  name === 'any' || !!appInfo(cfg, vsys, name) || !!find(cfg.appGroups, vsys, name) || !!find(cfg.appFilters, vsys, name);

export const defaultPorts = (cfg, vsys, name) => {
  const x = appInfo(cfg, vsys, name);
  return x ? [...(x.ports || []), ...(x.secure || [])] : [];
};

/* ---------- services ---------- */

export const portMatches = (spec, port) =>
  String(spec || '').split(',').some((p) => {
    const [lo, hi = lo] = p.trim().split('-').map(Number);
    return port >= lo && port <= hi;
  });

export function matchService(cfg, vsys, names, app, proto, port, seen = new Set()) {
  return (names || []).some((n) => {
    if (n === 'any') return true;
    if (n === 'application-default') {
      const ports = app === null ? null : defaultPorts(cfg, vsys, app);
      return ports === null ? true : ports.includes(`${proto}/${port}`);
    }
    if (seen.has(n)) return false;
    const g = find(cfg.serviceGroups, vsys, n);
    if (g) return matchService(cfg, vsys, g.members, app, proto, port, new Set(seen).add(n));
    const s = find(cfg.services, vsys, n) || PREDEFINED_SERVICES.find((x) => x.name === n);
    return !!s && s.proto === proto && portMatches(s.port, port);
  });
}

export const serviceExists = (cfg, vsys, name) =>
  ['any', 'application-default'].includes(name) ||
  !!find(cfg.services, vsys, name) ||
  !!find(cfg.serviceGroups, vsys, name) ||
  PREDEFINED_SERVICES.some((x) => x.name === name);

/* ---------- web sites ---------- */

export const isSite = (s) => /^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}(\/\S*)?$/i.test(s || '');

// "github.com" is that name only, "*.github.com" is anything under it.
export const siteMatches = (pattern, host) => {
  const p = pattern.toLowerCase().replace(/\/.*$/, '');
  const h = (host || '').toLowerCase();
  return p.startsWith('*.') ? h.endsWith(p.slice(1)) && h.length > p.length - 1 : h === p;
};

export const customCategories = (cfg, vsys, host) =>
  visible(cfg.urlCats, vsys).filter((c) => c.entries.some((e) => siteMatches(e, host))).map((c) => c.name);

export const matchUrl = (cfg, vsys, names, category, host) =>
  !names || !names.length || names.includes('any') || names.includes(category) || customCategories(cfg, vsys, host).some((c) => names.includes(c));

/* ---------- users, schedules ---------- */

export const matchUser = (cfg, names, user) => {
  if (!names || !names.length || names.includes('any')) return true;
  if (!user) return names.includes('unknown');
  if (names.includes('known-user') || names.includes(user)) return true;
  return names.some((n) => (cfg.userGroups || []).some((g) => g.name === n && g.members.includes(user)));
};

const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
export const scheduleActive = (cfg, vsys, name, now = new Date()) => {
  if (!name || name === 'none') return true;
  const s = find(cfg.schedules, vsys, name);
  if (!s) return true;
  const hm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
  return s.days.includes(DAYS[now.getDay()]) && hm >= s.start && hm <= s.end;
};
