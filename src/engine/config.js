// Everything that treats the configuration as a document: commit checks, diff, references.
import { isCidr, isIp, network, covers, inCidr, literalRanges } from './ip.js';
import {
  addressExists, appExists, visible, serviceExists, find, rangesOf, expandApps, appInfo, matchService, defaultPorts,
} from './resolve.js';
import { l3 } from './simulate.js';
import { URL_CATEGORIES } from './apps.js';
import { tr } from '../i18n.js';

export const clone = (o) => JSON.parse(JSON.stringify(o));

let n = Date.now() % 100000;
export const uid = (p = 'r') => `${p}${(++n).toString(36)}${Math.random().toString(36).slice(2, 5)}`;

/* ---------- commit validation ---------- */

const superset = (big, small) => big.includes('any') || small.every((x) => big.includes(x));

function shadows(cfg, vsys, a, b) {
  if (a.disabled || b.disabled) return false;
  if (!superset(a.from, b.from) || !superset(a.to, b.to)) return false;
  if (a.type !== 'universal' && a.type !== b.type) return false;
  if (!a.user.includes('any') && !b.user.every((u) => a.user.includes(u))) return false;
  if (a.url && !a.url.includes('any') && !b.url.every((u) => a.url.includes(u))) return false;
  if (a.schedule && a.schedule !== 'none') return false;
  if (!covers(rangesOf(cfg, vsys, a.src, a.negSrc), rangesOf(cfg, vsys, b.src, b.negSrc))) return false;
  if (!covers(rangesOf(cfg, vsys, a.dst, a.negDst), rangesOf(cfg, vsys, b.dst, b.negDst))) return false;
  if (!rangesOf(cfg, vsys, b.src, b.negSrc).length || !rangesOf(cfg, vsys, b.dst, b.negDst).length) return false;
  if (!a.app.includes('any')) {
    if (b.app.includes('any')) return false;
    if (!superset(expandApps(cfg, vsys, a.app), expandApps(cfg, vsys, b.app))) return false;
  }
  if (a.service.includes('any') || superset(a.service, b.service)) return true;
  if (b.service.includes('application-default') && !b.app.includes('any')) {
    return expandApps(cfg, vsys, b.app).every((x) => defaultPorts(cfg, vsys, x).every((p) => {
      const [proto, port] = p.split('/');
      return matchService(cfg, vsys, a.service, x, proto, Number(port));
    }));
  }
  return false;
}

export function validate(cfg) {
  const errors = [];
  const warnings = [];
  const E = (where, text) => errors.push({ where, text });
  const W = (where, text, kind) => warnings.push({ where, text, kind });
  const zoneOk = (v, z) => z === 'any' || cfg.zones.some((x) => x.vsys === v && x.name === z);

  cfg.interfaces.forEach((i) => {
    const at = `Network / Interfaces / ${i.name}`;
    if (i.ip && !isCidr(i.ip)) E(at, tr`"${i.ip}" is not an address with a mask, for example 10.10.70.1/24`);
    if (i.zone && !zoneOk(i.vsys, i.zone)) E(at, tr`zone ${i.zone} does not exist in ${i.vsys}`);
    if (i.vr && !cfg.vrs.some((v) => v.name === i.vr)) E(at, tr`virtual router ${i.vr} does not exist`);
    if (i.mgmt && !cfg.mgmtProfiles.some((m) => m.name === i.mgmt)) E(at, tr`management profile ${i.mgmt} does not exist`);
    if (i.ip && !i.zone) W(at, tr`has an address but no security zone: all its traffic will be dropped`);
    if (i.ip && !i.vr) W(at, tr`has an address but no virtual router`);
  });
  const up = l3(cfg).filter((i) => isCidr(i.ip));
  up.forEach((a, k) => up.slice(k + 1).forEach((b) => {
    if (a.vr === b.vr && a.vr && covers(literalRanges(network(a.ip)), literalRanges(network(b.ip)))) E(`Network / Interfaces / ${b.name}`, tr`subnet overlaps with ${a.name} in ${a.vr}`);
    else if (a.ip.split('/')[0] === b.ip.split('/')[0]) E(`Network / Interfaces / ${b.name}`, tr`same address as ${a.name}`);
  }));
  cfg.vrs.forEach((v) => v.routes.forEach((r) => {
    const at = `Network / Virtual Routers / ${v.name} / ${r.name}`;
    if (!isCidr(r.dest)) E(at, tr`"${r.dest}" is not a network`);
    if (r.nhType === 'ip') {
      if (!isIp(r.nextHop)) E(at, tr`next hop is not an address`);
      else if (!up.some((i) => i.vr === v.name && inCidr(r.nextHop, network(i.ip)))) W(at, tr`next hop ${r.nextHop} is not on a connected network, the route stays inactive`);
    }
    if (r.nhType === 'next-vr' && !cfg.vrs.some((x) => x.name === r.nextHop)) E(at, tr`virtual router ${r.nextHop} does not exist`);
  }));
  cfg.addressGroups.forEach((g) => {
    if (g.type === 'static') g.members.forEach((m) => !addressExists(cfg, g.loc, m) && E(`Objects / Address Groups / ${g.name}`, tr`${m} does not exist`));
  });

  cfg.vsys.forEach(({ id: v }) => {
    const names = new Set();
    (cfg.security[v] || []).forEach((r, k, all) => {
      const at = `${v} / Security / ${r.name}`;
      if (names.has(r.name)) E(at, tr`another rule has the same name`);
      names.add(r.name);
      [...r.from, ...r.to].forEach((z) => !zoneOk(v, z) && E(at, tr`zone ${z} does not exist`));
      [...r.src, ...r.dst].forEach((x) => !addressExists(cfg, v, x) && E(at, tr`address ${x} does not exist`));
      r.app.forEach((x) => !appExists(cfg, v, x) && E(at, tr`application ${x} does not exist`));
      r.service.forEach((x) => !serviceExists(cfg, v, x) && E(at, tr`service ${x} does not exist`));
      r.url.forEach((x) => x !== 'any' && !URL_CATEGORIES.includes(x) && !visible(cfg.urlCats, v).some((c) => c.name === x) && E(at, tr`URL category ${x} does not exist`));
      if (r.profile?.mode === 'group' && !find(cfg.profileGroups, v, r.profile.group)) E(at, tr`the security profile group is missing`);
      if (r.disabled) return;
      const above = all.slice(0, k).find((a) => shadows(cfg, v, a, r));
      if (above) W(at, tr`is shadowed by ${above.name}: it will never match`, 'shadow');
      if (r.action === 'allow' && r.from.includes('any') && r.to.includes('any') && r.src.includes('any') && r.dst.includes('any') && r.app.includes('any')) W(at, tr`allows everything`);
      if (r.action === 'allow' && !r.app.includes('any')) {
        const apps = expandApps(cfg, v, r.app);
        r.app.forEach((x) => {
          const miss = (appInfo(cfg, v, x)?.needs || []).filter((d) => !apps.includes(d));
          if (miss.length) W(at, tr`application ${x} also needs ${miss.join(', ')}`);
        });
      }
    });
    const nn = new Set();
    (cfg.nat[v] || []).forEach((r) => {
      const at = `${v} / NAT / ${r.name}`;
      if (nn.has(r.name)) E(at, tr`another rule has the same name`);
      nn.add(r.name);
      r.from.forEach((z) => !zoneOk(v, z) && E(at, tr`zone ${z} does not exist`));
      if (!r.to || r.to === 'any') W(at, tr`destination zone is any`);
      if (r.to && !zoneOk(v, r.to)) E(at, tr`zone ${r.to} does not exist`);
      [...r.src, ...r.dst, ...(r.sAddr || [])].forEach((x) => !addressExists(cfg, v, x) && E(at, tr`address ${x} does not exist`));
      if (r.sType === 'dipp' && r.sAddrType === 'interface' && !r.sIf) E(at, tr`source translation needs an interface`);
      if (r.sType !== 'none' && (r.sType !== 'dipp' || r.sAddrType === 'translated') && !r.sAddr?.length) E(at, tr`source translation needs a translated address`);
      if (r.dType !== 'none' && !r.dAddr) E(at, tr`destination translation needs a translated address`);
      if (r.dType !== 'none' && r.dAddr && !addressExists(cfg, v, r.dAddr)) E(at, tr`address ${r.dAddr} does not exist`);
    });
    ['pbf', 'decryption'].forEach((k) => (cfg[k][v] || []).forEach((r) => {
      const at = `${v} / ${k === 'pbf' ? 'Policy Based Forwarding' : 'Decryption'} / ${r.name}`;
      [...r.from, ...(Array.isArray(r.to) ? r.to : [])].forEach((z) => !zoneOk(v, z) && E(at, tr`zone ${z} does not exist`));
      [...r.src, ...r.dst].forEach((x) => !addressExists(cfg, v, x) && E(at, tr`address ${x} does not exist`));
    }));
  });
  return { errors, warnings };
}

/* ---------- diff between running and candidate ---------- */

const SECTIONS = [
  ['interfaces', 'Interface'], ['zones', 'Zone'], ['vrs', 'Virtual router'], ['mgmtProfiles', 'Interface management profile'],
  ['addresses', 'Address'], ['addressGroups', 'Address group'], ['edls', 'External dynamic list'], ['apps', 'Application'], ['appGroups', 'Application group'], ['appFilters', 'Application filter'],
  ['services', 'Service'], ['serviceGroups', 'Service group'], ['tags', 'Tag'], ['urlCats', 'URL category'], ['schedules', 'Schedule'], ['avProfiles', 'Antivirus profile'], ['spyProfiles', 'Anti-spyware profile'],
  ['vulnProfiles', 'Vulnerability profile'], ['urlProfiles', 'URL filtering profile'], ['fileProfiles', 'File blocking profile'], ['profileGroups', 'Profile group'], ['userGroups', 'User group'], ['vsys', 'Virtual system'],
];
const RULES = [['security', 'Security rule'], ['nat', 'NAT rule'], ['pbf', 'Forwarding rule'], ['decryption', 'Decryption rule']];
const keyOf = (o) => (o.id && !o.vsys ? o.id : `${o.vsys || o.loc || ''}/${o.name}`);
const show = (v) => {
  if (Array.isArray(v)) return v.length && typeof v[0] === 'object' ? `${v.length} entries` : v.join(', ') || 'empty';
  if (v && typeof v === 'object') return Object.entries(v).filter(([, x]) => x !== '').map(([k, x]) => `${k} ${x}`).join(', ');
  return v === '' || v === undefined ? 'empty' : String(v);
};

function diffList(before, after, label, scope, ordered) {
  const out = [];
  const b = new Map(before.map((o) => [keyOf(o), o]));
  const a = new Map(after.map((o) => [keyOf(o), o]));
  after.forEach((o) => {
    const old = b.get(keyOf(o));
    if (!old) return out.push({ op: 'add', label, scope, name: o.name });
    const fields = Object.keys({ ...old, ...o }).filter((k) => JSON.stringify(old[k]) !== JSON.stringify(o[k]));
    if (fields.length) out.push({ op: 'edit', label, scope, name: o.name, fields: fields.map((k) => ({ k, from: show(old[k]), to: show(o[k]) })) });
  });
  before.forEach((o) => !a.has(keyOf(o)) && out.push({ op: 'delete', label, scope, name: o.name }));
  if (ordered) {
    const common = (l, m) => l.map(keyOf).filter((k) => m.has(k)).join();
    if (common(before, a) !== common(after, b)) out.push({ op: 'move', label, scope, name: 'rule order' });
  }
  return out;
}

export function diff(before, after) {
  const out = SECTIONS.flatMap(([k, l]) => diffList(before[k] || [], after[k] || [], l, ''));
  RULES.forEach(([k, l]) => after.vsys.forEach(({ id }) => out.push(...diffList(before[k][id] || [], after[k][id] || [], l, id, true))));
  after.vsys.forEach(({ id }) => {
    if (JSON.stringify(before.defaultRules[id]) !== JSON.stringify(after.defaultRules[id])) out.push({ op: 'edit', label: 'Default rules', scope: id, name: 'interzone-default / intrazone-default', fields: [] });
  });
  if (before.hostname !== after.hostname) out.push({ op: 'edit', label: 'Setup', scope: '', name: 'hostname', fields: [{ k: 'hostname', from: before.hostname, to: after.hostname }] });
  return out;
}

/* ---------- references: who uses this object, and rename ---------- */

const inList = (o, k, where) => ({ where, get: () => o[k] || [], set: (v) => (o[k] = v) });
const inField = (o, k, where) => ({ where, get: () => [o[k]], set: ([v]) => (o[k] = v ?? '') });

function slots(cfg, kind, loc) {
  const S = [];
  const scopes = loc === 'shared' || !loc ? cfg.vsys.map((v) => v.id) : [loc];
  const each = (k, label, fn) => scopes.forEach((v) => (cfg[k][v] || []).forEach((r) => fn(r, `${v} ${label} rule ${r.name}`)));
  if (kind === 'address') {
    each('security', 'security', (r, w) => S.push(inList(r, 'src', w), inList(r, 'dst', w)));
    each('nat', 'NAT', (r, w) => S.push(inList(r, 'src', w), inList(r, 'dst', w), inList(r, 'sAddr', w), inField(r, 'dAddr', w)));
    each('pbf', 'forwarding', (r, w) => S.push(inList(r, 'src', w), inList(r, 'dst', w)));
    each('decryption', 'decryption', (r, w) => S.push(inList(r, 'src', w), inList(r, 'dst', w)));
    cfg.addressGroups.forEach((g) => S.push(inList(g, 'members', `address group ${g.name}`)));
  }
  if (kind === 'service') {
    each('security', 'security', (r, w) => S.push(inList(r, 'service', w)));
    each('nat', 'NAT', (r, w) => S.push(inField(r, 'service', w)));
    each('pbf', 'forwarding', (r, w) => S.push(inField(r, 'service', w)));
    cfg.serviceGroups.forEach((g) => S.push(inList(g, 'members', `service group ${g.name}`)));
  }
  if (kind === 'app') {
    each('security', 'security', (r, w) => S.push(inList(r, 'app', w)));
    cfg.appGroups.forEach((g) => S.push(inList(g, 'members', `application group ${g.name}`)));
  }
  if (kind === 'zone') {
    each('security', 'security', (r, w) => S.push(inList(r, 'from', w), inList(r, 'to', w)));
    each('nat', 'NAT', (r, w) => S.push(inList(r, 'from', w), inField(r, 'to', w)));
    each('pbf', 'forwarding', (r, w) => S.push(inList(r, 'from', w)));
    each('decryption', 'decryption', (r, w) => S.push(inList(r, 'from', w), inList(r, 'to', w)));
    cfg.interfaces.filter((i) => i.vsys === loc).forEach((i) => S.push(inField(i, 'zone', `interface ${i.name}`)));
  }
  if (kind === 'vr') {
    cfg.interfaces.forEach((i) => S.push(inField(i, 'vr', `interface ${i.name}`)));
    cfg.vrs.forEach((v) => v.routes.filter((r) => r.nhType === 'next-vr').forEach((r) => S.push(inField(r, 'nextHop', `route ${r.name} in ${v.name}`))));
  }
  if (kind === 'iface') {
    each('nat', 'NAT', (r, w) => S.push(inField(r, 'sIf', w), inField(r, 'toIf', w)));
    each('pbf', 'forwarding', (r, w) => S.push(inField(r, 'egress', w)));
    cfg.vrs.forEach((v) => v.routes.forEach((r) => S.push(inField(r, 'iface', `route ${r.name} in ${v.name}`))));
  }
  if (kind === 'mgmt') cfg.interfaces.forEach((i) => S.push(inField(i, 'mgmt', `interface ${i.name}`)));
  if (kind === 'tag') {
    each('security', 'security', (r, w) => S.push(inList(r, 'tags', w)));
    each('nat', 'NAT', (r, w) => S.push(inList(r, 'tags', w)));
    cfg.addresses.forEach((a) => S.push(inList(a, 'tags', `address ${a.name}`)));
  }
  if (kind === 'urlCat') {
    each('security', 'security', (r, w) => S.push(inList(r, 'url', w)));
    each('decryption', 'decryption', (r, w) => S.push(inList(r, 'url', w)));
    cfg.urlProfiles.forEach((p) => S.push({
      where: `URL filtering profile ${p.name}`,
      get: () => Object.keys(p.categories),
      set: (keys) => {
        const v = Object.values(p.categories);
        p.categories = Object.fromEntries(keys.map((x, i) => [x, v[i]]));
      },
    }));
  }
  if (kind === 'schedule') each('security', 'security', (r, w) => S.push(inField(r, 'schedule', w)));
  if (kind === 'userGroup') each('security', 'security', (r, w) => S.push(inList(r, 'user', w)));
  if (kind === 'profileGroup') each('security', 'security', (r, w) => r.profile && S.push(inField(r.profile, 'group', w)));
  if (['av', 'spy', 'vuln', 'url', 'file'].includes(kind)) {
    each('security', 'security', (r, w) => r.profile?.mode === 'profiles' && S.push(inField(r.profile, kind, w)));
    cfg.profileGroups.forEach((g) => S.push(inField(g, kind, `profile group ${g.name}`)));
  }
  return S;
}

export const REF_KIND = {
  addresses: 'address', addressGroups: 'address', edls: 'address', services: 'service', serviceGroups: 'service', apps: 'app', appGroups: 'app', appFilters: 'app',
  zones: 'zone', vrs: 'vr', interfaces: 'iface', mgmtProfiles: 'mgmt', tags: 'tag', urlCats: 'urlCat', schedules: 'schedule', userGroups: 'userGroup', profileGroups: 'profileGroup',
  avProfiles: 'av', spyProfiles: 'spy', vulnProfiles: 'vuln', urlProfiles: 'url', fileProfiles: 'file',
};

export function references(cfg, coll, obj) {
  const kind = REF_KIND[coll];
  if (!kind) return [];
  return [...new Set(slots(cfg, kind, obj.vsys || obj.loc).filter((s) => s.get().includes(obj.name)).map((s) => s.where))];
}

export function rename(cfg, coll, obj, to) {
  const kind = REF_KIND[coll];
  if (!kind || obj.name === to) return;
  slots(cfg, kind, obj.vsys || obj.loc).forEach((s) => {
    const v = s.get();
    if (v.includes(obj.name)) s.set(v.map((x) => (x === obj.name ? to : x)));
  });
}
