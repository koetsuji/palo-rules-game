// Packet walk. Follows the documented PAN-OS flow order for a new session:
// ingress zone, route lookup, NAT match on original addresses, second lookup after
// destination NAT, security policy (original addresses, final destination zone),
// content inspection, egress. Then the reply is walked back, because half of real
// tickets are about the reply.
import { isIp, isPrivate, inCidr, inRanges, cidr, toInt, toIp, network } from './ip.js';
import {
  addressRanges, rangesOf, matchAddress, expandApps, matchService, matchUser, scheduleActive,
  appInfo, find, defaultPorts, matchUrl, customCategories,
} from './resolve.js';
import { tr } from '../i18n.js';

/* ---------- network model ---------- */

export const segmentOf = (iface) => (iface.tag ? `vlan:${iface.tag}` : `port:${iface.name}`);

export const segmentLabel = (seg, lab) => {
  if (!seg) return tr`nothing`;
  if (seg === 'internet') return tr`the Internet`;
  if (seg.startsWith('vlan:')) {
    const tag = seg.slice(5);
    const v = (lab?.vlans || []).find((x) => String(x.tag) === tag);
    return v ? `VLAN ${tag} (${v.name})` : `VLAN ${tag}`;
  }
  return `${seg.slice(5)} (untagged)`;
};

const parentOf = (cfg, iface) => {
  const [p, sub] = iface.name.split('.');
  return sub && !/^(tunnel|loopback)/.test(p) ? cfg.interfaces.find((i) => i.name === p) : null;
};

export const isUp = (cfg, iface) => {
  const p = parentOf(cfg, iface);
  return iface.up !== false && (!p || p.up !== false);
};

export const l3 = (cfg) => cfg.interfaces.filter((i) => i.ip && isUp(cfg, i));

export const zoneOf = (iface) => iface.zone || '';

export const dnsMap = (lab) =>
  Object.fromEntries(lab.hosts.filter((h) => h.fqdn).map((h) => [h.fqdn, h.publicIp || h.ip]));

/* ---------- routing ---------- */

export function routeTable(cfg, vrName) {
  const vr = cfg.vrs.find((v) => v.name === vrName);
  const connected = l3(cfg)
    .filter((i) => i.vr === vrName)
    .map((i) => ({ kind: 'connected', name: i.name, dest: network(i.ip), iface: i, metric: 0 }));
  const fixed = (vr?.routes || []).map((r) => {
    const out = { kind: 'static', name: r.name, dest: network(r.dest), metric: Number(r.metric || 10), nhType: r.nhType, nextHop: r.nextHop };
    if (r.nhType === 'ip') {
      out.iface = r.iface
        ? l3(cfg).find((i) => i.name === r.iface)
        : l3(cfg).find((i) => i.vr === vrName && inCidr(r.nextHop, network(i.ip)));
      out.active = !!out.iface;
    } else out.active = true;
    return out;
  });
  return [...connected.map((r) => ({ ...r, active: true })), ...fixed];
}

export function lookup(cfg, vrName, ip, depth = 0) {
  if (depth > 4) return null;
  const best = routeTable(cfg, vrName)
    .filter((r) => r.active && inCidr(ip, r.dest))
    .sort((a, b) => cidr(b.dest).bits - cidr(a.dest).bits || (a.kind === 'connected' ? -1 : b.kind === 'connected' ? 1 : a.metric - b.metric))[0];
  if (!best) return null;
  if (best.nhType === 'next-vr') {
    const r = lookup(cfg, best.nextHop, ip, depth + 1);
    return r && { ...r, via: [best.name, ...(r.via || [])] };
  }
  return { ...best, vr: vrName };
}

/* ---------- who owns an address on a segment ---------- */

const ifIp = (i) => i.ip.split('/')[0];

function proxyArp(cfg, iface, ip) {
  if (!inCidr(ip, network(iface.ip))) return false;
  const rules = (cfg.nat[iface.vsys] || []).filter((r) => !r.disabled);
  return rules.some((r) => {
    if (r.dType !== 'none' && !r.dst.includes('any') && inRanges(ip, rangesOf(cfg, iface.vsys, r.dst, false))) return true;
    if (r.sType !== 'none' && r.sAddr?.length) return inRanges(ip, rangesOf(cfg, iface.vsys, r.sAddr, false));
    return false;
  });
}

function owner(cfg, lab, seg, ip) {
  const ifaces = l3(cfg).filter((i) => segmentOf(i) === seg);
  const direct = ifaces.find((i) => ifIp(i) === ip);
  if (direct) return { type: 'fw', iface: direct };
  const host = lab.hosts.find((h) => !h.off && h.segment === seg && h.ip === ip);
  if (host) return { type: 'host', host };
  if (lab.isp && seg === lab.isp.segment && ip === lab.isp.ip) return { type: 'isp' };
  const proxy = ifaces.find((i) => proxyArp(cfg, i, ip));
  if (proxy) return { type: 'fw', iface: proxy, proxy: true };
  return null;
}

/* ---------- policy matching ---------- */

const list = (v) => (v || []).join(', ');

export function whyNot(cfg, vsys, r, c, dns, { ignoreApp = false } = {}) {
  if (r.disabled) return tr`rule is disabled`;
  if (!r.from.includes('any') && !r.from.includes(c.from)) return tr`source zone is ${c.from}, the rule wants ${list(r.from)}`;
  if (!r.to.includes('any') && !r.to.includes(c.to)) return tr`destination zone is ${c.to}, the rule wants ${list(r.to)}`;
  if (r.type === 'intrazone' && c.from !== c.to) return tr`the rule only covers traffic inside one zone`;
  if (r.type === 'interzone' && c.from === c.to) return tr`the rule only covers traffic between two zones`;
  if (!matchAddress(cfg, vsys, r.src, r.negSrc, c.src, dns)) return tr`source ${c.src} is ${r.negSrc ? tr`excluded by` : tr`not in`} ${list(r.src)}`;
  if (!matchAddress(cfg, vsys, r.dst, r.negDst, c.dst, dns)) return tr`destination ${c.dst} is ${r.negDst ? tr`excluded by` : tr`not in`} ${list(r.dst)}`;
  if (!matchUser(cfg, r.user, c.user)) return tr`user is ${c.user || tr`unknown`}, the rule wants ${list(r.user)}`;
  if (!scheduleActive(cfg, vsys, r.schedule, c.now)) return tr`schedule ${r.schedule} is not active now`;
  if (ignoreApp) {
    // First packet: no payload yet, so only the port can be judged. A deny that names an
    // application cannot act before App-ID has seen some traffic.
    if (r.action !== 'allow' && (!r.app.includes('any') || (r.url && !r.url.includes('any')))) return tr`application not known yet`;
    if (r.service.includes('application-default') && !r.app.includes('any')) {
      const ok = expandApps(cfg, vsys, r.app).some((a) => defaultPorts(cfg, vsys, a).includes(`${c.proto}/${c.port}`));
      return ok ? '' : 'port';
    }
    return matchService(cfg, vsys, r.service, null, c.proto, c.port) ? '' : 'port';
  }
  if (!matchUrl(cfg, vsys, r.url, c.url, c.urlHost)) return tr`site ${c.urlHost || c.dst} (${c.url || tr`no category`}) is not in ${list(r.url)}`;
  if (!r.app.includes('any') && !expandApps(cfg, vsys, r.app).includes(c.app)) return tr`application is ${c.app}, the rule wants ${list(r.app)}`;
  if (!matchService(cfg, vsys, r.service, c.app, c.proto, c.port)) {
    return r.service.includes('application-default')
      ? tr`${c.app} on ${c.proto}/${c.port} is not its default port (${defaultPorts(cfg, vsys, c.app).join(', ') || 'none'})`
      : tr`port ${c.proto}/${c.port} is not in ${list(r.service)}`;
  }
  return '';
}

export const DEFAULT_RULES = {
  intra: { id: 'intrazone-default', name: 'intrazone-default', action: 'allow', isDefault: true },
  inter: { id: 'interzone-default', name: 'interzone-default', action: 'deny', isDefault: true },
};

export function matchSecurity(cfg, vsys, c, dns, opts) {
  const evals = [];
  for (const r of cfg.security[vsys] || []) {
    const why = whyNot(cfg, vsys, r, c, dns, opts);
    evals.push({ id: r.id, name: r.name, match: !why, why, action: r.action });
    if (!why) return { rule: r, evals };
  }
  const key = c.from === c.to ? 'intra' : 'inter';
  const over = cfg.defaultRules?.[vsys]?.[key] || {};
  const rule = { ...DEFAULT_RULES[key], ...over, profile: { mode: 'none' } };
  evals.push({
    id: rule.id, name: rule.name, match: true, action: rule.action, why: '',
    note: key === 'inter' ? tr`no rule above matched, traffic between zones is denied by default` : tr`no rule above matched, traffic inside a zone is allowed by default`,
  });
  return { rule, evals };
}

export function matchNat(cfg, vsys, c, dns) {
  const evals = [];
  const rules = (cfg.nat[vsys] || []).flatMap((r) => {
    if (r.disabled || r.sType !== 'static-ip' || !r.biDir) return [r];
    return [r, { ...r, id: `${r.id}-rev`, name: tr`${r.name} (reverse)`, from: ['any'], src: ['any'], dst: r.sAddr, sType: 'none', dType: 'static', dAddr: r.src[0], dPort: '', biDir: false }];
  });
  for (const r of rules) {
    let why = '';
    if (r.disabled) why = tr`rule is disabled`;
    else if (!r.from.includes('any') && !r.from.includes(c.from)) why = tr`source zone is ${c.from}, the rule wants ${list(r.from)}`;
    else if (r.to !== 'any' && r.to !== c.to) why = tr`destination zone before NAT is ${c.to}, the rule wants ${r.to}`;
    else if (r.toIf && r.toIf !== 'any' && r.toIf !== c.egress) why = tr`egress interface is ${c.egress}, the rule wants ${r.toIf}`;
    else if (!matchAddress(cfg, vsys, r.src, false, c.src, dns)) why = tr`source ${c.src} is not in ${list(r.src)}`;
    else if (!matchAddress(cfg, vsys, r.dst, false, c.dst, dns)) why = tr`destination ${c.dst} is not in ${list(r.dst)}`;
    else if (!matchService(cfg, vsys, [r.service || 'any'], null, c.proto, c.port)) why = tr`port ${c.proto}/${c.port} is not in ${r.service}`;
    evals.push({ id: r.id, name: r.name, match: !why, why });
    if (!why) return { rule: r, evals };
  }
  return { rule: null, evals };
}

/* ---------- content inspection ---------- */

const PAYLOAD = {
  eicar: { type: 'virus', name: 'Eicar Test File', severity: 'medium' },
  exploit: { type: 'vulnerability', name: 'Remote Code Execution Attempt', severity: 'critical' },
  c2: { type: 'spyware', name: 'Generic C2 Beacon', severity: 'critical' },
  exe: { type: 'file', name: 'Windows Executable (EXE)', severity: 'low' },
};

const BLOCKING = ['block', 'drop', 'reset-both', 'reset-client', 'reset-server'];

export function profilesOf(cfg, vsys, rule) {
  const p = rule.profile || {};
  if (p.mode === 'profiles') return p;
  if (p.mode === 'group') return find(cfg.profileGroups, vsys, p.group) || {};
  return {};
}

function inspect(cfg, vsys, rule, flow, { app, readable, url, urlHost }) {
  const p = profilesOf(cfg, vsys, rule);
  const events = [];
  const urlProfile = p.url && find(cfg.urlProfiles, vsys, p.url);
  if (urlProfile && url && ['web-browsing', 'ssl', 'quic'].includes(app)) {
    // Your own categories are looked at before the built-in one.
    const mine = customCategories(cfg, vsys, urlHost).filter((c) => urlProfile.categories?.[c]);
    const cat = mine.find((c) => urlProfile.categories[c] === 'block') || mine[0] || url;
    const action = urlProfile.categories?.[cat] || 'allow';
    if (action !== 'allow') events.push({ type: 'url', name: tr`URL category ${cat}`, severity: 'informational', action, profile: urlProfile.name });
  }
  const t = PAYLOAD[flow.payload];
  if (t) {
    if (!readable) events.push({ missed: 'encrypted', ...t });
    else {
      const kind = { virus: ['av', 'avProfiles'], vulnerability: ['vuln', 'vulnProfiles'], spyware: ['spy', 'spyProfiles'], file: ['file', 'fileProfiles'] }[t.type];
      const prof = p[kind[0]] && find(cfg[kind[1]], vsys, p[kind[0]]);
      if (!prof) events.push({ missed: 'no-profile', ...t });
      else {
        let action;
        if (t.type === 'virus') {
          const dec = { 'web-browsing': 'http', smtp: 'smtp', ftp: 'ftp', 'ms-ds-smb': 'smb' }[app] || 'http';
          action = prof.decoders?.[dec] || 'alert';
        } else if (t.type === 'file') action = (prof.block || []).includes('exe') ? 'block' : 'alert';
        else action = prof.severities?.[t.severity] || 'alert';
        events.push({ ...t, action, profile: prof.name });
      }
    }
  }
  return events;
}

/* ---------- one pass through the firewall ---------- */


function pass(ctx, ingress, pkt) {
  const { cfg, lab, flow, dns, steps } = ctx;
  const vsys = ingress.vsys;
  const vname = `${vsys} ${cfg.vsys.find((v) => v.id === vsys)?.name || ''}`.trim();
  const step = (stage, ok, title, detail, extra = {}) => steps.push({ vsys, stage, ok, title, detail, ...extra });
  const base = { vsys, ingress, orig: { ...pkt }, from: zoneOf(ingress), to: '', app: flow.app, user: '', xlate: { ...pkt } };
  const drop = (reason, text, extra = {}) => ({ status: 'drop', reason, text, session: { ...base, ...extra } });

  if (!base.from) {
    step('ingress', false, tr`Arrives on ${ingress.name}`, tr`This interface has no security zone, so the firewall drops everything that enters here.`);
    return drop('no-zone', tr`${ingress.name} has no zone`);
  }
  if (!ingress.vr) {
    step('ingress', false, tr`Arrives on ${ingress.name}`, tr`This interface is not in a virtual router, so there is no routing table to use.`);
    return drop('no-vr', tr`${ingress.name} has no virtual router`);
  }
  const userHost = lab.hosts.find((h) => h.ip === pkt.src);
  const zoneObj = cfg.zones.find((z) => z.vsys === vsys && z.name === base.from);
  base.user = zoneObj?.userId && userHost?.user ? userHost.user : '';
  step('ingress', true, tr`Enters ${vname} on ${ingress.name}`, tr`${ingress.name} belongs to zone ${base.from}, so the source zone is ${base.from}.${base.user ? tr` User-ID maps ${pkt.src} to ${base.user}.` : ''}`, { zone: base.from, iface: ingress.name });

  /* forwarding */
  const c0 = { from: base.from, src: pkt.src, dst: pkt.dst, proto: pkt.proto, port: pkt.dport, user: base.user, app: flow.app };
  const go = (dst) => {
    const own = l3(cfg).find((i) => ifIp(i) === dst && i.vr === ingress.vr);
    if (own) return { local: true, iface: own, kind: 'local', dest: `${dst}/32`, name: own.name, vr: ingress.vr };
    const pbf = (cfg.pbf?.[vsys] || []).find((r) => !r.disabled && (r.from.includes('any') || r.from.includes(base.from)) &&
      matchAddress(cfg, vsys, r.src, false, pkt.src, dns) && matchAddress(cfg, vsys, r.dst, false, dst, dns) &&
      matchService(cfg, vsys, [r.service || 'any'], null, pkt.proto, pkt.dport));
    if (pbf && pbf.action === 'discard') return { discard: true, pbf };
    if (pbf && pbf.action === 'forward') {
      const iface = l3(cfg).find((i) => i.name === pbf.egress);
      if (iface) return { kind: 'pbf', name: pbf.name, iface, nextHop: pbf.nextHop || '', dest: 'policy', pbf, vr: ingress.vr };
    }
    return lookup(cfg, ingress.vr, dst);
  };
  const say = (r) => r.kind === 'pbf' ? tr`Policy based forwarding rule ${r.name} sends it out ${r.iface.name}.`
    : r.local ? tr`${ifIp(r.iface)} is the firewall's own address on ${r.iface.name}.`
    : tr`${ingress.vr} matches ${r.dest} (${r.kind}${r.kind === 'static' ? tr`, route ${r.name}` : ''}) and sends it out ${r.iface.name}${r.nextHop ? tr` to ${r.nextHop}` : ''}.`;

  let r1 = go(pkt.dst);
  if (!r1) {
    step('route', false, tr`No route to ${pkt.dst}`, tr`${ingress.vr} has no matching entry, not even a default route. The packet is dropped before a session exists, so nothing shows in the traffic log.`, { vr: ingress.vr });
    return drop('no-route', tr`${ingress.vr} has no route to ${pkt.dst}`);
  }
  if (r1.discard || r1.nhType === 'discard') {
    step('route', false, tr`Sent to discard`, r1.discard ? tr`Policy based forwarding rule ${r1.pbf.name} discards it.` : tr`Route ${r1.name} in ${ingress.vr} has next hop Discard.`);
    return drop('discard', tr`the route discards this traffic`);
  }
  let to = zoneOf(r1.iface);
  if (!to) {
    step('route', false, tr`Leaves by ${r1.iface.name}`, tr`The egress interface has no security zone, so the packet is dropped.`);
    return drop('no-zone', tr`${r1.iface.name} has no zone`);
  }
  step('route', true, tr`Routed towards ${to}`, tr`${say(r1)} That makes the destination zone ${to}.`, { zone: to, iface: r1.iface.name, vr: r1.vr || ingress.vr });

  /* NAT match: original packet, zones from the first lookup */
  const nat = matchNat(cfg, vsys, { ...c0, to, egress: r1.iface.name }, dns);
  const x = { ...pkt };
  let out = r1;
  if (nat.rule && nat.rule.dType !== 'none') {
    const target = nat.rule.dAddr;
    const rr = addressRanges(cfg, vsys, target, dns);
    if (!rr.length) {
      step('nat', false, tr`NAT rule ${nat.rule.name}`, tr`The translated destination "${target || tr`empty`}" does not resolve to an address.`, { evals: nat.evals });
      return drop('nat', tr`the destination translation is empty`, { natRule: nat.rule.name });
    }
    x.dst = toIp(rr[0][0]);
    if (nat.rule.dPort) x.dport = Number(nat.rule.dPort);
    out = go(x.dst);
    if (!out || out.discard || out.nhType === 'discard') {
      step('nat', false, tr`NAT rule ${nat.rule.name}`, tr`Destination becomes ${x.dst}, but ${ingress.vr} has no route to it.`, { evals: nat.evals });
      return drop('no-route', tr`no route to translated address ${x.dst}`, { natRule: nat.rule.name });
    }
    to = zoneOf(out.iface);
    if (!to) return drop('no-zone', tr`${out.iface.name} has no zone`);
  }
  if (nat.rule && nat.rule.sType !== 'none') {
    const n = nat.rule;
    if (n.sType === 'dipp' && n.sAddrType !== 'translated') {
      const i = l3(cfg).find((k) => k.name === n.sIf);
      if (i) x.src = ifIp(i);
    } else {
      const rr = rangesOf(cfg, vsys, n.sAddr, false, dns);
      if (rr.length) {
        const srcR = rangesOf(cfg, vsys, n.src, false, dns).find(([lo, hi]) => toInt(pkt.src) >= lo && toInt(pkt.src) <= hi);
        const same = n.sType === 'static-ip' && srcR && srcR[1] - srcR[0] === rr[0][1] - rr[0][0];
        x.src = toIp(same ? rr[0][0] + (toInt(pkt.src) - srcR[0]) : rr[0][0]);
      }
    }
    if (n.sType === 'dipp') x.sport = 1024 + ((pkt.sport * 7919) % 60000);
  }
  const natBits = [];
  if (x.src !== pkt.src) natBits.push(tr`source ${pkt.src} becomes ${x.src}`);
  if (x.dst !== pkt.dst || x.dport !== pkt.dport) natBits.push(tr`destination ${pkt.dst}:${pkt.dport} becomes ${x.dst}:${x.dport}`);
  step('nat', true,
    nat.rule ? (natBits.length ? tr`NAT rule ${nat.rule.name}` : tr`NAT rule ${nat.rule.name} (no translation)`) : tr`No address translation`,
    nat.rule
      ? (natBits.length ? tr`On the way out, ${natBits.join(tr` and `)}.${x.dst !== pkt.dst ? tr` A second route lookup for ${x.dst} moves the destination zone to ${to}.` : ''}` : tr`The rule matches and says to leave the addresses alone.`)
      : nat.evals.length ? (nat.evals.length === 1 ? tr`The only NAT rule here does not match. Addresses stay as they are.` : tr`${nat.evals.length} NAT rules checked, none matched. Addresses stay as they are.`) : tr`There are no NAT rules in this vsys.`,
    { evals: nat.evals, natRule: nat.rule?.name, xlate: x });

  /* decryption decides what App-ID can see */
  const host = ctx.target;
  const url = host?.category || '';
  const urlHost = isIp(flow.to) ? '' : host?.fqdn || flow.to; // the name the client asked for
  const cd = { ...c0, to, url, urlHost, now: ctx.now };
  let app = flow.app;
  let readable = !appInfo(cfg, vsys, app)?.encrypted;
  const dec = !readable && (cfg.decryption?.[vsys] || []).find((r) => !whyNot(cfg, vsys, { ...r, app: ['any'], service: ['any'], user: ['any'], type: 'universal' }, cd, dns));
  if (dec && dec.action === 'decrypt' && app === 'ssl') {
    app = flow.innerApp || 'web-browsing';
    readable = true;
  }

  /* security policy */
  const c = { ...cd, app };
  const first = matchSecurity(cfg, vsys, c, dns, { ignoreApp: true });
  const final = matchSecurity(cfg, vsys, c, dns);
  const early = first.rule.action !== 'allow';
  // A probe (nc -z) opens the connection and sends nothing, so only the port is ever judged.
  const { rule, evals } = flow.probe ? first : early ? { rule: first.rule, evals: final.evals } : final;
  Object.assign(base, { to, app, xlate: x, natRule: nat.rule?.name || '', rule: rule.name, ruleId: rule.id, action: rule.action, egress: out.iface, decrypted: !!(dec && dec.action === 'decrypt'), url, logEnd: rule.isDefault ? !!rule.logEnd : rule.logEnd !== false, logStart: !!rule.logStart });
  if (dec) step('decrypt', true, dec.action === 'decrypt' ? tr`Decrypted by ${dec.name}` : tr`Left encrypted by ${dec.name}`, dec.action === 'decrypt' ? tr`The firewall opens the TLS session. App-ID now sees ${app} instead of ssl.` : tr`A no-decrypt rule matched, so the content stays private and cannot be inspected.`);

  const hitText = rule.isDefault
    ? tr`No rule matched, so ${rule.name} applies: ${rule.action}.`
    : tr`First match from the top is ${rule.name}: ${rule.action}.`;
  if (rule.action !== 'allow') {
    const silent = !base.logEnd;
    step('policy', false, tr`Blocked by ${rule.name}`,
      `${hitText}${early ? tr` It is dropped on the first packet, so App-ID never runs.` : tr` App-ID recognised ${app}.`}${silent ? tr` This rule does not log, so you will not see it in Monitor.` : ''}`, { evals });
    return { status: 'deny', reason: 'policy-deny', text: tr`${rule.name} in ${vname}`, session: { ...base, app: early ? 'not-applicable' : app } };
  }
  step('policy', true, tr`Allowed by ${rule.name}`, tr`${hitText} The rule is checked against ${c.src} to ${c.dst} (addresses before NAT), ${c.from} to ${c.to} (zone after NAT).`, { evals });

  /* inspection */
  const events = flow.probe ? [] : inspect(cfg, vsys, rule, flow, { app, readable, url, urlHost });
  const blocked = events.find((e) => BLOCKING.includes(e.action));
  base.threats = events.filter((e) => !e.missed);
  if (blocked) {
    step('inspect', false, tr`Stopped by ${blocked.profile}`, tr`${blocked.name} (${blocked.severity}) detected. Action: ${blocked.action}. The session was allowed by policy, then killed by content inspection.`, { threat: blocked });
    return { status: 'threat', reason: 'threat', text: tr`${blocked.name} blocked by profile ${blocked.profile}`, session: base };
  }
  const missed = events.find((e) => e.missed);
  const alert = events.find((e) => e.action);
  if (missed) step('inspect', null, tr`${missed.name} not seen`, missed.missed === 'encrypted' ? tr`The session is encrypted and there is no decryption rule for it, so no profile can read the content.` : tr`No ${missed.type} profile is attached to ${rule.name}, so nobody looks at the content.`);
  else if (alert) step('inspect', null, `${alert.name}: ${alert.action}`, tr`Profile ${alert.profile} logged it and let it through.`);

  /* traffic to the firewall itself */
  if (out.local) {
    const mp = cfg.mgmtProfiles.find((m) => m.name === out.iface.mgmt);
    const key = { ping: 'ping', ssh: 'ssh', ssl: 'https', 'web-browsing': 'http', snmp: 'snmp', telnet: 'telnet' }[flow.app];
    const okIp = !mp?.permitted?.length || mp.permitted.some((p) => inCidr(pkt.src, p));
    const ok = !!(mp && key && mp[key] && okIp);
    step('local', ok, ok ? tr`${out.iface.name} answers` : tr`${out.iface.name} stays silent`,
      ok ? tr`Interface management profile ${mp.name} allows ${key}.`
        : !mp ? tr`${out.iface.name} has no interface management profile, so it does not answer ${flow.app}.`
        : !okIp ? tr`${pkt.src} is not in the permitted addresses of ${mp.name}.`
        : tr`Interface management profile ${mp.name} does not allow ${flow.app}.`);
    return { status: ok ? 'local' : 'silent', reason: 'mgmt-profile', text: tr`${out.iface.name} does not answer ${flow.app}`, session: base };
  }
  step('egress', true, tr`Leaves by ${out.iface.name}`, tr`${x.src} to ${x.dst}${x.dport !== pkt.dport ? `:${x.dport}` : ''}, ${out.nextHop ? tr`next hop ${out.nextHop}` : tr`directly connected`}, on ${segmentLabel(segmentOf(out.iface), lab)}.`, { zone: to, iface: out.iface.name });
  return { status: 'forward', session: base, iface: out.iface, nextHop: out.nextHop || x.dst, pkt: x };
}

/* ---------- the full trip ---------- */

let clock = 0;
const newSport = () => 49152 + ((clock++ * 3571) % 16000);

export function resolveTarget(lab, to) {
  const h = lab.hosts.find((x) => x.id === to || x.name === to);
  if (h) return h.ip;
  const named = lab.hosts.find((x) => x.fqdn && x.fqdn === to);
  if (named) return named.publicIp || named.ip;
  return isIp(to) ? to : null;
}

export function normaliseFlow(cfg, lab, flow) {
  const app = flow.app || 'ssl';
  const info = appInfo(cfg, 'shared', app) || cfg.apps?.find((x) => x.name === app);
  const [dp, dn] = (info?.ports?.[0] || 'tcp/0').split('/');
  return { payload: 'none', ...flow, app, proto: flow.proto || dp, port: flow.port === undefined || flow.port === '' ? Number(dn) : Number(flow.port) };
}

export function simulate(cfg, lab, input, { now = new Date() } = {}) {
  const flow = normaliseFlow(cfg, lab, input);
  const src = lab.hosts.find((h) => h.id === flow.from || h.name === flow.from);
  const dst = resolveTarget(lab, flow.to);
  const steps = [];
  const sessions = [];
  const dns = dnsMap(lab);
  const pkt0 = { src: src?.ip, dst, sport: flow.sport || newSport(), dport: flow.port, proto: flow.proto };
  const target = lab.hosts.find((h) => h.ip === dst && (h.internet || !src?.internet)) || lab.hosts.find((h) => h.publicIp === dst);
  const ctx = { cfg, lab, flow, dns, steps, now, target };
  const finish = (status, reason, summary) => {
    const result = { flow, src, dst, sport: pkt0.sport, target: result0.target || target, status, ok: status === 'allowed', reason, summary, steps, sessions, missing: result0.missing };
    result.logs = buildLogs(result, now);
    result.threats = sessions.flatMap((s) => (s.threats || []).map((t) => ({ ...t, time: now, vsys: s.vsys, rule: s.rule, src: s.orig.src, dst: s.orig.dst, app: s.app, from: s.from, to: s.to, url: s.url })));
    return result;
  };
  const result0 = {};

  if (!src) return finish('failed', 'no-source', tr`Pick a source host.`);
  if (!dst) return finish('failed', 'dns', tr`"${flow.to}" does not resolve to an address.`);
  if (src.off) return finish('failed', 'off', tr`${src.name} is powered off.`);

  /* first hop from the client */
  let here; // { type:'fw', iface } | { type:'host', host } | { type:'isp' }
  if (src.internet) {
    steps.push({ stage: 'host', ok: true, title: tr`${src.name} sends the packet`, detail: tr`${src.ip} to ${dst}, ${flow.app} on ${flow.proto}/${flow.port}, across the Internet.` });
    here = { type: 'isp' };
  } else {
    if (inCidr(dst, network(`${src.ip}/${src.prefix}`))) {
      const o = owner(cfg, lab, src.segment, dst);
      if (!o) {
        steps.push({ stage: 'host', ok: false, title: tr`Nobody answers`, detail: tr`${dst} is in the same subnet as ${src.name}, but no device answers for it on ${segmentLabel(src.segment, lab)}.` });
        return finish('failed', 'arp', tr`No device answers for ${dst} on ${segmentLabel(src.segment, lab)}.`);
      }
      if (o.type === 'host') {
        steps.push({ stage: 'l2', ok: true, title: tr`Stays inside the VLAN`, detail: tr`${src.name} and ${o.host.name} share ${segmentLabel(src.segment, lab)}. They talk directly through the switch and the firewall never sees it.` });
        result0.target = o.host;
        const open = flow.app === 'ping' || o.host.services.some((s) => s.proto === flow.proto && Number(s.port) === flow.port);
        steps.push({ stage: 'server', ok: open, title: open ? tr`${o.host.name} answers` : tr`${o.host.name} refuses`, detail: open ? tr`No firewall rule was involved.` : tr`Nothing listens on ${flow.proto}/${flow.port}.` });
        return finish(open ? 'allowed' : 'reset', open ? 'l2' : 'closed', open ? tr`Same VLAN: the firewall is not in the path.` : tr`${o.host.name} has nothing on ${flow.proto}/${flow.port}.`);
      }
      here = o;
    } else {
      const o = src.gw && owner(cfg, lab, src.segment, src.gw);
      if (!o || o.type !== 'fw') {
        const any = l3(cfg).find((i) => segmentOf(i) === src.segment);
        steps.push({ stage: 'host', ok: false, title: tr`${src.name} cannot reach its gateway`, detail: any ? tr`Its gateway is ${src.gw || tr`empty`}, but the firewall is ${ifIp(any)} on ${segmentLabel(src.segment, lab)}.` : tr`No firewall interface exists on ${segmentLabel(src.segment, lab)}, so nobody answers for ${src.gw || tr`the gateway`}.` });
        return finish('failed', 'gateway', any ? tr`${src.name} uses the wrong gateway.` : tr`${segmentLabel(src.segment, lab)} has no interface on the firewall yet.`);
      }
      here = o;
    }
    steps.push({ stage: 'host', ok: true, title: tr`${src.name} sends the packet`, detail: tr`${src.ip} to ${dst}, ${flow.app} on ${flow.proto}/${flow.port}. ${here.iface && ifIp(here.iface) === dst ? tr`It is addressed to the firewall itself.` : tr`It goes to the gateway ${src.gw}.`}` });
  }

  let pkt = pkt0;
  let server = null;
  let lastSeg = src.segment;
  for (let hop = 0; hop < 8; hop++) {
    if (here.type === 'isp') {
      // Internet side: only public addresses are routed there.
      if (isPrivate(pkt.dst)) {
        steps.push({ stage: 'internet', ok: false, title: tr`Lost on the Internet`, detail: tr`${pkt.dst} is a private address. Internet routers drop it.` });
        return finish('failed', 'private-dst', tr`${pkt.dst} is private and cannot be reached over the Internet.`);
      }
      const net = lab.isp && inCidr(pkt.dst, lab.isp.net);
      if (net) {
        const o = owner(cfg, lab, lab.isp.segment, pkt.dst);
        if (!o || o.type !== 'fw') {
          steps.push({ stage: 'internet', ok: false, title: tr`Nobody answers for ${pkt.dst}`, detail: tr`The provider delivers ${lab.isp.net} to you, but the firewall only answers for its own interface address and for addresses used in a NAT rule.` });
          return finish('failed', 'arp', tr`The firewall does not answer for ${pkt.dst}. No NAT rule uses that address.`);
        }
        here = o;
        lastSeg = lab.isp.segment;
        continue;
      }
      const h = lab.hosts.find((x) => x.internet && x.ip === pkt.dst && !x.off);
      if (!h) {
        steps.push({ stage: 'internet', ok: false, title: tr`No server at ${pkt.dst}`, detail: tr`The packet left your network, but nothing answers at that address.` });
        return failAfter('aged-out', tr`Nothing answers at ${pkt.dst}.`);
      }
      server = h;
      break;
    }
    if (here.type === 'host') {
      server = here.host;
      break;
    }
    const res = pass(ctx, here.iface, pkt);
    sessions.push(res.session);
    if (res.status === 'drop') {
      res.session.dead = true;
      return finish('failed', res.reason, cap(res.text) + '.');
    }
    if (res.status === 'deny') {
      res.session.dead = true;
      return finish('denied', res.reason, tr`Blocked by ${res.text}.`);
    }
    if (res.status === 'threat') return finish('threat', 'threat', cap(res.text) + '.');
    if (res.status === 'silent') return finish('failed', res.reason, cap(res.text) + '.');
    if (res.status === 'local') {
      const back = walkBack(ctx, sessions, src, { local: true });
      return back.ok ? finish('allowed', 'ok', `${res.session.egress.name} answered.`) : finish('failed', 'return', back.text);
    }
    pkt = { ...res.pkt };
    const seg = segmentOf(res.iface);
    lastSeg = seg;
    const o = owner(cfg, lab, seg, res.nextHop);
    if (!o || (o.type === 'fw' && o.iface === res.iface)) {
      result0.missing = { iface: res.iface.name, ip: res.nextHop };
      steps.push({ stage: 'l2', ok: false, title: tr`Nobody answers for ${res.nextHop}`, detail: tr`The firewall asks for ${res.nextHop} on ${segmentLabel(seg, lab)} and gets no reply. In the log this looks like: allow, then aged-out.` });
      return finish('failed', 'arp', tr`No device answers for ${res.nextHop} on ${segmentLabel(seg, lab)}.`);
    }
    if (o.type === 'fw') steps.push({ stage: 'link', ok: true, title: tr`Crosses ${segmentLabel(seg, lab)}`, detail: tr`${res.iface.vsys} hands the packet to ${o.iface.vsys} at ${ifIp(o.iface)}. The next vsys starts from zero with its own zones and rules.` });
    here = o;
  }
  if (!server) return finish('failed', 'loop', tr`The packet loops between routers.`);
  result0.target = server;

  /* server */
  const open = flow.app === 'ping' || server.services.some((s) => s.proto === pkt.proto && Number(s.port) === pkt.dport);
  steps.push({ stage: 'server', ok: open, title: open ? tr`Reaches ${server.name}` : tr`${server.name} refuses`, detail: open ? tr`${server.name} (${server.ip}) receives it from ${pkt.src} and replies.` : tr`The packet arrived, but nothing listens on ${pkt.proto}/${pkt.dport}. The server sends a reset.` });

  const back = walkBack(ctx, sessions, src, { server, pkt, lastSeg });
  if (!back.ok) return failAfter('aged-out', back.text);
  if (!open) return finish('reset', 'closed', tr`${server.name} has nothing on ${pkt.proto}/${pkt.dport}.`);
  return finish('allowed', 'ok', tr`${src.name} reached ${server.name}.`);

  function failAfter(reason, text) {
    return finish('failed', reason, text);
  }
}

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function walkBack(ctx, sessions, src, { local, server, pkt, lastSeg }) {
  const { cfg, lab, steps } = ctx;
  const bad = (title, detail, text, raw = '') => {
    steps.push({ stage: 'return', ok: false, title, detail, raw });
    return { ok: false, text };
  };
  if (!local) {
    const target = pkt.src;
    const last = sessions[sessions.length - 1];
    if (server.internet) {
      if (isPrivate(target)) {
        return bad(tr`The reply gets lost`, tr`${server.name} answers to ${target}, a private address that does not exist on the Internet. The packet needed source NAT on the way out.`, tr`The reply to ${target} cannot come back: no source NAT was applied.`);
      }
      if (last) {
        const o = owner(cfg, lab, lab.isp.segment, target);
        if (!o || o.type !== 'fw') return bad(tr`The reply gets lost`, tr`${server.name} answers to ${target}, but the firewall does not answer for that address.`, tr`Nobody answers for ${target} on the Internet side.`);
      }
    } else if (inCidr(target, network(`${server.ip}/${server.prefix}`))) {
      const o = owner(cfg, lab, server.segment, target);
      if (!o || o.type !== 'fw') return bad(tr`The reply takes a shortcut`, tr`${server.name} and ${target} share a subnet, so the reply goes straight across the switch and skips the firewall. The client expected it from another address and ignores it.`, tr`The reply bypasses the firewall. Add source NAT to this rule.`);
    } else {
      const o = server.gw && owner(cfg, lab, server.segment, server.gw);
      const mine = l3(cfg).find((i) => segmentOf(i) === lastSeg);
      if (!o || o.type !== 'fw') return bad(tr`${server.name} cannot answer`, tr`Its default gateway is ${server.gw || tr`empty`} and nobody owns that address. The firewall is ${mine ? ifIp(mine) : tr`elsewhere`} on that VLAN. The log shows allow and aged-out, with 0 bytes received.`, tr`${server.name} has the wrong default gateway, so its reply never leaves the VLAN.`);
    }
  }
  for (let i = sessions.length - 1; i >= 0; i--) {
    const s = sessions[i];
    const inVr = (local && i === sessions.length - 1 ? s.ingress : s.egress).vr;
    const want = s.orig.src;
    const r = lookup(cfg, inVr, want);
    if (!r || r.nhType === 'discard') return bad(tr`No way back in ${s.vsys}`, tr`${inVr} has no route to ${want}, so the reply is dropped here.`, tr`${inVr} has no return route to ${want}.`);
    const prev = i > 0 ? sessions[i - 1].egress : null;
    const hop = r.nextHop || want;
    const o = owner(cfg, lab, segmentOf(r.iface), hop);
    const okPrev = prev ? o?.type === 'fw' && o.iface === prev : src.internet ? o?.type === 'isp' : o?.type === 'host' && o.host === src;
    if (!okPrev) {
      const where = o?.type === 'fw' ? `${o.iface.vsys}` : o?.type === 'isp' ? tr`the Internet provider` : o?.type === 'host' ? o.host.name : tr`nobody`;
      return bad(tr`The reply goes the wrong way`, tr`In ${s.vsys}, ${inVr} sends the reply for ${want} by ${r.kind === 'static' ? tr`route ${r.name} (${r.dest})` : r.iface.name} to ${where}${o?.type === 'fw' ? tr`, which never saw the first packet and drops it` : ''}. It should go back ${prev ? tr`to ${prev.vsys}` : tr`out ${s.ingress.name}`}.`, tr`${inVr} has no proper return route to ${want}: the reply goes to ${where}.`, o?.type === 'fw' ? 'which never saw' : '');
    }
    if (zoneOf(r.iface) !== s.from) return bad(tr`The reply leaves by another zone`, tr`The session came in from ${s.from}, but the route back points to ${zoneOf(r.iface) || tr`an interface without zone`}.`, tr`Asymmetric routing in ${s.vsys}.`);
  }
  steps.push({ stage: 'return', ok: true, title: tr`The reply comes back`, detail: sessions.length ? tr`It matches the existing session, so no extra rule is needed. NAT is undone on the way.` : tr`Direct reply.` });
  return { ok: true };
}

/* ---------- logs ---------- */

let sessionId = 40211;
export function buildLogs(result, now) {
  const { sessions, status, reason, flow, steps } = result;
  const out = [];
  sessions.forEach((s) => {
    if (!s.rule) return; // dropped before policy: only global counters, no traffic log
    const denied = s.action !== 'allow';
    if (denied ? !s.logEnd : !s.logEnd && !s.logStart) return;
    const alive = status === 'allowed' || status === 'reset' || status === 'threat';
    const type = denied ? (s.app === 'not-applicable' ? 'drop' : 'deny') : 'end';
    const tcp = flow.proto === 'tcp';
    const end = denied ? 'policy-deny' : status === 'threat' ? 'threat' : status === 'reset' && tcp ? 'tcp-rst-from-server' : status === 'allowed' ? (tcp ? 'tcp-fin' : 'aged-out') : 'aged-out';
    const sent = denied ? 66 : alive ? 1240 + (s.orig.sport % 4000) : tcp ? 264 : 74;
    const recv = denied || !alive ? 0 : status === 'reset' ? 60 : 3400 + ((s.orig.sport * 13) % 42000);
    out.push({
      id: ++sessionId, time: now, vsys: s.vsys, type, from: s.from, to: s.to, src: s.orig.src, dst: s.orig.dst, user: s.user,
      natSrc: s.xlate.src !== s.orig.src ? s.xlate.src : '', natDst: s.xlate.dst !== s.orig.dst ? s.xlate.dst : '', natRule: s.natRule,
      sport: s.orig.sport, dport: s.orig.dport, proto: s.orig.proto, app: !denied && ((!alive && tcp) || flow.probe) ? 'incomplete' : s.app, action: denied ? s.action : 'allow',
      rule: s.rule, ruleId: s.ruleId, end, sent, recv, ingress: s.ingress.name, egress: s.egress?.name || '', url: s.url, decrypted: s.decrypted,
      trace: { flow, steps, status, reason, summary: result.summary, src: result.src, target: result.target, dst: result.dst, sessions },
    });
  });
  return out;
}
