// On-call incidents. Take a config that works, break one thing the way real life does,
// and keep the break only if somebody would notice it and nothing gets opened by accident.
import { simulate } from './simulate.js';
import { clone } from './config.js';
import { AMBIENT } from '../data/company.js';
import { TICKETS } from '../data/tickets.js';
import { tr } from '../i18n.js';

// Same code, same incident, on every computer.
export const seeded = (code) => {
  let h = 2166136261;
  for (const c of `palo ${code}`) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  return () => {
    h = (h + 0x6d2b79f5) >>> 0;
    let x = Math.imul(h ^ (h >>> 15), 1 | h);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
};

const pick = (l, rnd) => l[Math.floor(rnd() * l.length)];
const last = (ip, n) => ip.replace(/\d+(\/\d+)?$/, (m) => (m.includes('/') ? `${n}/${m.split('/')[1]}` : String(n)));
const rulesOf = (c, k) => c.vsys.flatMap((v) => c[k][v.id].map((r, i) => ({ v: v.id, r, i }))).filter((x) => !x.r.disabled);

/* Each fault edits the config or the lab in place and says what it did. */
const FAULTS = [
  { area: tr`the server itself`, run: (c, lab, rnd) => {
    const h = pick(lab.hosts.filter((x) => !x.internet && x.gw && x.services.length), rnd);
    const good = h.gw;
    h.gw = last(h.gw, 254);
    return tr`${h.name} had default gateway ${h.gw} instead of ${good}. Its replies never left the VLAN.`;
  } },
  { area: tr`the server itself`, run: (c, lab, rnd) => {
    const h = pick(lab.hosts.filter((x) => !x.internet && x.services.length), rnd);
    const s = pick(h.services, rnd);
    h.services = h.services.filter((x) => x !== s);
    return tr`The ${s.app} service on ${h.name} (${s.proto}/${s.port}) was stopped. The firewall was innocent.`;
  } },
  { area: tr`routing`, run: (c, lab, rnd) => {
    const vr = pick(c.vrs.filter((v) => v.routes.length), rnd);
    const r = pick(vr.routes, rnd);
    vr.routes = vr.routes.filter((x) => x !== r);
    return tr`The static route ${r.name} (${r.dest}) was missing in ${vr.name}.`;
  } },
  { area: tr`routing`, run: (c, lab, rnd) => {
    const vr = pick(c.vrs.filter((v) => v.routes.some((r) => r.nhType === 'ip')), rnd);
    const r = pick(vr.routes.filter((x) => x.nhType === 'ip'), rnd);
    const good = r.nextHop;
    r.nextHop = last(good, (Number(good.split('.').pop()) % 3) + 4);
    return tr`Route ${r.name} in ${vr.name} pointed to ${r.nextHop} instead of ${good}.`;
  } },
  { area: tr`security policy`, run: (c, lab, rnd) => {
    const { v, r } = pick(rulesOf(c, 'security').filter((x) => x.r.action === 'allow'), rnd);
    r.disabled = true;
    return tr`Security rule ${r.name} in ${v} was disabled.`;
  } },
  { area: tr`security policy`, run: (c, lab, rnd) => {
    const { v, r } = pick(rulesOf(c, 'security').filter((x) => x.r.action === 'allow' && !x.r.dst.includes('any')), rnd);
    r.negDst = !r.negDst;
    return tr`The negate box on the destination of ${r.name} in ${v} was ${r.negDst ? tr`ticked` : tr`cleared`} by mistake.`;
  } },
  { area: tr`security policy`, run: (c, lab, rnd) => {
    const { v, r } = pick(rulesOf(c, 'security').filter((x) => x.r.action === 'allow' && x.r.src.length === 1 && !x.r.src.includes('any')), rnd);
    c.security[v].unshift({ ...clone(r), id: 'incident-deny', name: 'Quarantine-Test', app: ['any'], service: ['any'], user: ['any'], url: ['any'], action: 'deny', profile: { mode: 'none' }, tags: [], desc: '' });
    return tr`Someone left a deny rule, Quarantine-Test, at the top of ${v}. It caught everything ${r.name} was meant to allow.`;
  } },
  { area: tr`objects`, run: (c, lab, rnd) => {
    const o = pick(c.addresses.filter((x) => x.type === 'ip-netmask' && !/^rfc/.test(x.name) && !x.value.includes('/16')), rnd);
    const good = o.value;
    o.value = o.value.replace(/\.(\d+)\.(\d+)(\/\d+)?$/, (m, a, b, net) => (net ? `.${Number(a) + 1}.${b}${net}` : `.${a}.${Number(b) + 1}`));
    return tr`The address object ${o.name} held ${o.value} instead of ${good}. Every rule using it was wrong at once.`;
  } },
  { area: tr`objects`, run: (c, lab, rnd) => {
    const g = pick(c.appGroups.filter((x) => x.members.length > 1), rnd);
    const m = pick(g.members, rnd);
    g.members = g.members.filter((x) => x !== m);
    return tr`Application ${m} was removed from the group ${g.name}.`;
  } },
  { area: tr`NAT`, run: (c, lab, rnd) => {
    const { v, r } = pick(rulesOf(c, 'nat'), rnd);
    if (r.src.length > 1) {
      const m = pick(r.src, rnd);
      r.src = r.src.filter((x) => x !== m);
      return tr`${m} was removed from the source of NAT rule ${r.name} in ${v}.`;
    }
    r.disabled = true;
    return tr`NAT rule ${r.name} in ${v} was disabled.`;
  } },
  { area: tr`interfaces and zones`, run: (c, lab, rnd) => {
    const i = pick(c.interfaces.filter((x) => x.ip && x.zone), rnd);
    const good = i.zone;
    i.zone = '';
    return tr`${i.name} had lost its security zone (${good}). An interface without a zone drops everything.`;
  } },
  { area: tr`interfaces and zones`, run: (c, lab, rnd) => {
    const i = pick(c.interfaces.filter((x) => x.ip && x.tag), rnd);
    const good = i.tag;
    i.tag = String(Number(i.tag) + 1);
    return tr`${i.name} carried VLAN tag ${i.tag} instead of ${good}.`;
  } },
  { area: tr`interfaces and zones`, run: (c, lab, rnd) => {
    const i = pick(c.interfaces.filter((x) => x.ip && x.name.includes('.')), rnd);
    i.up = false;
    return tr`${i.name} was administratively down.`;
  } },
];

const key = (f) => `${f.from}>${f.to}:${f.app}:${f.port || ''}`;
export const flowPool = () => {
  const all = [...AMBIENT, ...TICKETS.flatMap((t) => t.checks.filter((c) => c.flow && !c.flow.payload).map((c) => c.flow))];
  return [...new Map(all.map((f) => [key(f), f])).values()];
};

const VOICE = {
  ssl: (a, b) => tr`${a} cannot open https://${b} any more. The page just loads forever.`,
  'web-browsing': (a, b) => tr`${a} cannot open http://${b} any more.`,
  ssh: (a, b) => tr`SSH from ${a} to ${b} stopped working this morning. Nobody touched anything, as usual.`,
  'ms-ds-smb': (a, b) => tr`The file share on ${b} does not open from ${a}. It was fine yesterday.`,
  dns: (a, b) => tr`${a} cannot resolve names through ${b}.`,
  postgres: (a, b) => tr`The application on ${a} shows database errors. It uses ${b}.`,
  'hp-jetdirect': (a, b) => tr`${a} sends print jobs to ${b} and nothing comes out.`,
  ping: (a, b) => tr`Monitoring alert: ${b} does not answer ping from ${a}.`,
  snmp: (a, b) => tr`Monitoring alert: no SNMP data from ${b} since 06:40. Poller is ${a}.`,
  kerberos: (a, b) => tr`The user on ${a} cannot log in. The domain controller is ${b}.`,
};

export function makeIncident(cfg, lab, rnd = Math.random) {
  const pool = flowPool();
  const judge = (c, l) => pool.map((f) => simulate(c, l, f).ok);
  const before = judge(cfg, lab);
  for (let n = 0; n < 80; n++) {
    const c = clone(cfg);
    const l = clone(lab);
    const fault = pick(FAULTS, rnd);
    let cause;
    try {
      cause = fault.run(c, l, rnd);
    } catch {
      continue; // nothing of that kind left in this config
    }
    const after = judge(c, l);
    if (after.some((ok, i) => ok && !before[i])) continue;
    const broken = pool.filter((f, i) => before[i] && !after[i]);
    if (!broken.length || broken.length > 9) continue;
    const flow = pick(broken, rnd);
    const say = VOICE[flow.app] || ((a, b) => tr`${a} cannot reach ${b} any more.`);
    return {
      cfg: c, lab: l, flow, cause, area: fault.area, text: say(flow.from, flow.to), others: broken.length - 1,
      worked: pool.filter((f, i) => before[i]), refused: pool.filter((f, i) => !before[i]),
    };
  }
  return null;
}

export function judgeIncident(inc, cfg, lab) {
  const run = (f) => simulate(cfg, lab, f);
  const main = run(inc.flow);
  const lost = inc.worked.map((f) => ({ f, r: run(f) })).filter((x) => !x.r.ok);
  const opened = inc.refused.map((f) => ({ f, r: run(f) })).filter((x) => x.r.ok);
  const name = (x) => tr`${x.f.from} to ${x.f.to} (${x.f.app})`;
  const results = [
    { label: tr`${inc.flow.from} reaches ${inc.flow.to} (${inc.flow.app})`, ok: main.ok, result: main },
    { label: tr`Everything that worked before the incident works again`, ok: !lost.length, result: lost[0]?.r || null, note: lost.length ? tr`Still down: ${lost.slice(0, 2).map(name).join(', ')}${lost.length > 2 ? tr` and ${lost.length - 2} more` : ''}` : '' },
    { label: tr`Your fix did not open anything new`, ok: !opened.length, result: opened[0]?.r || null, note: opened.length ? tr`Now open: ${opened.slice(0, 2).map(name).join(', ')}` : '' },
  ];
  return { ok: results.every((r) => r.ok), results };
}
