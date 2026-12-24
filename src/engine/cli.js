// The operational command line of the firewall, over the simulated state.
// Output follows the layout an admin knows, shortened to the fields that exist here.
import { isIp, inCidr, network } from './ip.js';
import { l3, lookup, routeTable, segmentOf, matchSecurity, matchNat, dnsMap, isUp } from './simulate.js';

export const CLI_COMMANDS = [
  'show system info', 'show clock', 'show interface all', 'show interface <name>', 'show arp all', 'show routing route', 'show routing route virtual-router <vr>',
  'show session all', 'show session all filter source <ip> destination <ip> destination-port <port> application <app>', 'show session id <id>',
  'show running security-policy', 'show running nat-policy', 'show counter global filter delta yes severity drop',
  'test security-policy-match from <zone> to <zone> source <ip> destination <ip> protocol <6|17|1> destination-port <port> application <app>',
  'test nat-policy-match from <zone> to <zone> source <ip> destination <ip> protocol <6|17|1> destination-port <port>',
  'test routing fib-lookup virtual-router <vr> ip <ip>', 'ping host <ip>', 'ping source <ip> host <ip>', 'set system setting target-vsys <vsys1|vsys2|vsys3|none>', 'clear counter global', 'help', 'exit',
];

const words = (s) => s.trim().split(/\s+/).filter(Boolean);
const FREE = /^</;

// What could come next, for the ? key and for Tab.
export function nextWords(line) {
  const parts = words(line);
  const open = line === '' || /\s$/.test(line);
  const done = open ? parts : parts.slice(0, -1);
  const start = open ? '' : parts[parts.length - 1];
  const fits = CLI_COMMANDS.map(words).filter((c) => c.length > done.length && done.every((w, i) => FREE.test(c[i]) || c[i] === w));
  return [...new Set(fits.map((c) => c[done.length]).filter((w) => FREE.test(w) || w.startsWith(start)))];
}

const pad = (v, n) => String(v ?? '').padEnd(n).slice(0, Math.max(n, 1));
const mac = (ip) => `00:1b:17:${ip.split('.').slice(1).map((o) => Number(o).toString(16).padStart(2, '0')).join(':')}`;
const ifIp = (i) => i.ip.split('/')[0];
const PROTO = { 6: 'tcp', 17: 'udp', 1: 'icmp' };
const NUM = { tcp: 6, udp: 17, icmp: 1 };
const block = (o) => Object.entries(o).map(([k, v]) => `        ${k} ${Array.isArray(v) ? (v.length > 1 ? `[ ${v.join(' ')} ]` : v[0]) : v};`).join('\n');

// Reasons that never reach the traffic log, under the name of the counter that shows them.
const COUNTER = {
  'policy-deny': ['flow_policy_deny', 'Session setup: denied by policy'], 'no-route': ['flow_fwd_l3_noroute', 'Packets dropped: no route'], discard: ['flow_fwd_l3_noroute', 'Packets dropped: no route'],
  arp: ['flow_fwd_l3_noarp', 'Packets dropped: no ARP'], 'no-zone': ['flow_fwd_notopology', 'Packets dropped: no forwarding configured on interface'], 'no-vr': ['flow_fwd_notopology', 'Packets dropped: no forwarding configured on interface'],
  'mgmt-profile': ['flow_host_service_deny', 'Device management session denied'], 'wrong-way': ['flow_tcp_non_syn_drop', 'Packets dropped: non-SYN TCP without session match'], tag: ['flow_rcv_dot1q_tag_err', 'Packets dropped: 802.1q tag not configured'],
};
export function counterFor(cfg, r) {
  if (r.reason === 'gateway' && r.src?.segment?.startsWith('vlan:') && !cfg.interfaces.some((i) => segmentOf(i) === r.src.segment)) return 'tag';
  const lost = r.steps.find((s) => s.stage === 'return' && !s.ok);
  if (lost && r.flow.proto === 'tcp' && r.sessions.length && lost.raw) return 'wrong-way';
  if (r.reason === 'arp' && !r.sessions.length) return null;
  return COUNTER[r.reason] ? r.reason : null;
}

export function cli(input, { cfg, lab, logs = [], recent = [], counters = {}, vsys = 'none', now = new Date() }) {
  const [main, ...pipes] = input.split('|').map((s) => s.trim());
  const w = words(main);
  let out = [];
  const say = (text) => out.push(...String(text).split('\n'));
  const extra = {};
  const at = (k) => {
    const i = w.indexOf(k);
    return i < 0 ? undefined : w[i + 1];
  };
  const is = (...x) => x.every((v, i) => w[i] === v);
  const scope = vsys === 'none' ? 'vsys1' : vsys;

  if (!w.length) return { out: [], ...extra };
  if (w[w.length - 1] === '?' || main.endsWith('?')) {
    const base = main.replace(/\?$/, '');
    nextWords(base ? `${base.trimEnd()} ` : '').forEach((x) => say(`  ${x}`));
  } else if (is('help')) CLI_COMMANDS.forEach((c) => say(`  ${c}`));
  else if (is('exit') || is('quit')) return { out: [], exit: true };
  else if (is('configure') || is('commit')) say('Configuration mode is not part of this lab. Use the web interface, then Commit.');
  else if (is('show', 'system', 'info')) say(`hostname: ${cfg.hostname}\nip-address: 192.168.255.10\nmodel: LAB-VM\nmulti-vsys: on\noperational-mode: normal`);
  else if (is('show', 'clock')) say(now.toString().replace(/ \(.*/, ''));
  else if (is('set', 'system', 'setting', 'target-vsys')) {
    const v = w[4];
    if (v !== 'none' && !cfg.vsys.some((x) => x.id === v)) say(`Invalid syntax. ${v || ''} is not a vsys`);
    else {
      extra.vsys = v;
      say(v === 'none' ? 'Session target vsys changed to none' : `Session target vsys changed to ${v}`);
    }
  } else if (is('show', 'interface')) {
    const n = w[2];
    if (!n || n === 'all' || n === 'logical') {
      say(`${pad('name', 18)}${pad('vsys', 6)}${pad('zone', 16)}${pad('forwarding', 12)}${pad('tag', 6)}${pad('state', 7)}address`);
      say('-'.repeat(82));
      cfg.interfaces.forEach((i) => say(`${pad(i.name, 18)}${pad((i.vsys || '').replace('vsys', ''), 6)}${pad(i.zone, 16)}${pad(i.vr ? `vr:${i.vr}` : 'N/A', 12)}${pad(i.tag || 0, 6)}${pad(isUp(cfg, i) ? 'up' : 'down', 7)}${i.ip || 'N/A'}`));
    } else {
      const i = cfg.interfaces.find((x) => x.name === n);
      if (!i) say(`interface ${n} not found`);
      else say(`Name: ${i.name}\nOperation mode: layer3\nState: ${isUp(cfg, i) ? 'up' : 'down'}\nVirtual router ${i.vr || 'N/A'}\nInterface management profile: ${i.mgmt || 'N/A'}\nInterface IP address: ${i.ip || 'N/A'}\nZone: ${i.zone || 'N/A'}, virtual system: ${i.vsys}\n802.1q tag: ${i.tag || 'untagged'}`);
    }
  } else if (is('show', 'arp')) {
    say(`${pad('interface', 18)}${pad('ip address', 17)}${pad('hw address', 20)}${pad('port', 14)}${pad('status', 8)}ttl`);
    say('-'.repeat(82));
    const ifs = l3(cfg);
    const row = (i, ip, ok, k) => say(`${pad(i.name, 18)}${pad(ip, 17)}${pad(ok ? mac(ip) : '(incomplete)', 20)}${pad(i.name.split('.')[0], 14)}${pad(ok ? 'c' : 'i', 8)}${ok ? 900 + ((k * 137) % 880) : 1}`);
    const only = w[2] && w[2] !== 'all' ? w[2] : null;
    ifs.filter((i) => !only || i.name === only).forEach((i, k) => {
      lab.hosts.filter((h) => !h.off && h.segment === segmentOf(i) && inCidr(h.ip, network(i.ip))).forEach((h, n) => row(i, h.ip, true, k * 3 + n));
      ifs.filter((x) => x !== i && segmentOf(x) === segmentOf(i)).forEach((x, n) => row(i, ifIp(x), true, k + n));
      if (lab.isp?.segment === segmentOf(i)) row(i, lab.isp.ip, true, k);
      [...new Set(recent.filter((r) => r.reason === 'arp' && r.missing?.iface === i.name).map((r) => r.missing.ip))].forEach((ip) => row(i, ip, false, 0));
    });
    say('');
    say('status: s - static, c - complete, e - expiring, i - incomplete');
  } else if (is('show', 'routing', 'route')) {
    say('flags: A:active, C:connect, S:static');
    cfg.vrs.filter((v) => !at('virtual-router') || v.name === at('virtual-router')).forEach((v) => {
      say(`\nVIRTUAL ROUTER: ${v.name}\n  ==========`);
      say(`${pad('destination', 20)}${pad('nexthop', 17)}${pad('metric', 8)}${pad('flags', 7)}interface`);
      routeTable(cfg, v.name).forEach((r) => say(`${pad(r.dest, 20)}${pad(r.nhType === 'discard' ? 'discard' : r.nextHop || ifIp(r.iface), 17)}${pad(r.metric, 8)}${pad(`${r.active ? 'A ' : '  '}${r.kind === 'connected' ? 'C' : 'S'}`, 7)}${r.iface?.name || ''}`));
    });
  } else if (is('test', 'routing', 'fib-lookup')) {
    const [vr, ip] = [at('virtual-router'), at('ip')];
    if (!cfg.vrs.some((v) => v.name === vr) || !isIp(ip || '')) say('usage: test routing fib-lookup virtual-router vr-corp ip 10.30.130.10');
    else {
      const r = lookup(cfg, vr, ip);
      say(`${'-'.repeat(80)}\nruntime route lookup\n${'-'.repeat(80)}\nvirtual-router:   ${vr}\ndestination:      ${ip}\nresult:`);
      say(!r ? '  No route to host' : r.nhType === 'discard' ? '  discard' : r.nextHop ? `  via ${r.nextHop} interface ${r.iface.name}, source ${ifIp(r.iface)}, metric ${r.metric}` : `  to host, interface ${r.iface.name}, source ${ifIp(r.iface)}`);
    }
  } else if (is('show', 'session', 'id')) {
    const l = logs.find((x) => String(x.id) === w[3]);
    if (!l) say(`session ${w[3] || ''} is not found`);
    else {
      say(`Session ${String(l.id).padStart(12)}\n`);
      say(`        c2s flow:\n                source:      ${l.src} [${l.from}]\n                dst:         ${l.dst}\n                proto:       ${NUM[l.proto]}\n                sport:       ${pad(l.sport, 16)}dport:      ${l.dport}\n                src user:    ${l.user || 'unknown'}`);
      say(`        s2c flow:\n                source:      ${l.natDst || l.dst} [${l.to}]\n                dst:         ${l.natSrc || l.src}\n                proto:       ${NUM[l.proto]}`);
      say(`        total byte count(c2s)                : ${l.sent}\n        total byte count(s2c)                : ${l.recv}\n        vsys                                 : ${l.vsys}\n        application                          : ${l.app}\n        rule                                 : ${l.rule}\n        nat-rule                             : ${l.natRule || ''}\n        URL filtering enabled                : ${l.url ? 'yes' : 'no'}\n        ingress interface                    : ${l.ingress}\n        egress interface                     : ${l.egress}\n        end-reason                           : ${l.end}`);
    }
  } else if (is('show', 'session', 'all')) {
    const f = { src: at('source'), dst: at('destination'), dport: at('destination-port'), app: at('application'), from: at('from'), to: at('to'), rule: at('rule') };
    const hit = logs.filter((l) => (vsys === 'none' || l.vsys === vsys) && Object.entries(f).every(([k, v]) => v === undefined || String(l[k]) === v)).slice(0, 40);
    if (!hit.length) say('No Active Sessions');
    else {
      say('-'.repeat(82));
      say(`${pad('ID', 9)}${pad('Application', 16)}${pad('State', 9)}${pad('Type', 6)}${pad('Flag', 6)}Src[Sport]/Zone/Proto (translated IP)`);
      say(`${pad('Vsys', 46)}Dst[Dport]/Zone (translated IP)`);
      say('-'.repeat(82));
      hit.forEach((l) => {
        const state = l.action !== 'allow' ? 'DISCARD' : l.end === 'aged-out' && !l.recv ? 'INIT' : 'ACTIVE';
        say(`${pad(l.id, 9)}${pad(l.app, 16)}${pad(state, 9)}${pad('FLOW', 6)}${pad(l.natSrc && l.natDst ? 'NB' : l.natSrc ? 'NS' : l.natDst ? 'ND' : '', 6)}${l.src}[${l.sport}]/${l.from}/${NUM[l.proto]}${l.natSrc ? `  (${l.natSrc})` : ''}`);
        say(`${pad(l.vsys, 46)}${l.dst}[${l.dport}]/${l.to}${l.natDst ? `  (${l.natDst})` : ''}`);
      });
    }
  } else if (is('show', 'running', 'security-policy')) {
    cfg.security[scope].filter((r) => !r.disabled).forEach((r, i) => say(`"${r.name}; index: ${i + 1}" {\n${block({ from: r.from, source: r.src, 'source-negate': r.negSrc ? 'yes' : 'no', to: r.to, destination: r.dst, 'destination-negate': r.negDst ? 'yes' : 'no', user: r.user, category: r.url, 'application/service': r.app.map((a) => `${a}/${r.service.join('+')}`), action: r.action })}\n}`));
    say(`(${scope})`);
  } else if (is('show', 'running', 'nat-policy')) {
    const l = cfg.nat[scope].filter((r) => !r.disabled);
    l.forEach((r, i) => say(`"${r.name}; index: ${i + 1}" {\n${block({ from: r.from, source: r.src, to: r.to, destination: r.dst, service: r.service, 'translate-to': r.sType === 'none' && r.dType === 'none' ? 'none' : `"${[r.sType !== 'none' && `src: ${r.sIf || r.sAddr.join(', ')} (${r.sType})`, r.dType !== 'none' && `dst: ${r.dAddr}${r.dPort ? `:${r.dPort}` : ''}`].filter(Boolean).join('; ')}"` })}\n}`));
    say(l.length ? `(${scope})` : `No NAT rules in ${scope}`);
  } else if (is('test', 'security-policy-match') || is('test', 'nat-policy-match')) {
    const nat = w[1] === 'nat-policy-match';
    const [src, dst, port] = [at('source'), at('destination'), Number(at('destination-port') || 0)];
    const proto = PROTO[at('protocol') || 6];
    if (!isIp(src || '') || !isIp(dst || '') || !proto) say(`usage: test ${w[1]} from Office-Trust to Interco_Vsys source 10.10.20.62 destination 10.30.140.10 protocol 6 destination-port 22`);
    else {
      const from = at('from');
      const to = at('to');
      const c = { from, to, src, dst, proto, port, user: at('source-user') || '', app: at('application') || '', url: '', urlHost: '' };
      const dns = dnsMap(lab);
      // Zones left out: take the first rule that fits with the zones it asks for.
      const zones = cfg.zones.filter((z) => z.vsys === scope).map((z) => z.name);
      const tries = (from ? [from] : zones).flatMap((a) => (to ? [to] : zones).map((b) => [a, b]));
      let found = null;
      for (const [a, b] of tries) {
        const r = nat ? matchNat(cfg, scope, { ...c, from: a, to: b, egress: 'any' }, dns) : matchSecurity(cfg, scope, { ...c, from: a, to: b }, dns, { ignoreApp: !c.app });
        if (r.rule && (!r.rule.isDefault || (from && to))) {
          found = r.rule;
          break;
        }
      }
      if (nat) say(!found ? 'No rule matched' : `${found.sType !== 'none' ? `Source-NAT: Rule matched: ${found.name}` : `Destination-NAT: Rule matched: ${found.name}`}\n${src}:0 => ${found.dType !== 'none' ? `${found.dAddr}${found.dPort ? `:${found.dPort}` : ''}` : found.sIf || found.sAddr.join(', ')}`);
      else if (!found) say('No rule matched');
      else if (found.isDefault) say(`"${found.name}" {\n${block({ from: 'any', to: 'any', action: found.action })}\n}`);
      else say(`"${found.name}; index: ${cfg.security[scope].filter((r) => !r.disabled).indexOf(found) + 1}" {\n${block({ from: found.from, source: found.src, to: found.to, destination: found.dst, user: found.user, 'application/service': found.app.map((a) => `${a}/${found.service.join('+')}`), action: found.action })}\n}`);
      say(`(${scope}${vsys === 'none' ? ', use "set system setting target-vsys" to test another one' : ''})`);
    }
  } else if (is('show', 'counter', 'global')) {
    const l = Object.entries(counters).filter(([, n]) => n > 0);
    const sum = {};
    l.forEach(([k, n]) => { const [name, text] = COUNTER[k]; sum[name] = [(sum[name]?.[0] || 0) + n, text]; });
    say('Global counters:');
    say(`${pad('name', 28)}${pad('value', 8)}${pad('severity', 10)}${pad('category', 10)}description`);
    say('-'.repeat(82));
    Object.entries(sum).forEach(([k, [n, text]]) => say(`${pad(k, 28)}${pad(n * 3, 8)}${pad('drop', 10)}${pad('flow', 10)}${text}`));
    say('-'.repeat(82));
    say(`Total counters shown: ${Object.keys(sum).length}`);
    if (w.includes('delta')) extra.resetCounters = true;
  } else if (is('clear', 'counter')) {
    extra.resetCounters = true;
    say('Global counters cleared');
  } else if (is('ping')) {
    const host = at('host');
    const from = at('source');
    const vr = from ? l3(cfg).find((i) => ifIp(i) === from)?.vr : cfg.interfaces.find((i) => i.vsys === scope && i.vr)?.vr;
    if (!isIp(host || '')) say('usage: ping source 10.255.0.1 host 10.255.0.3');
    else if (!vr) say(`bind: ${from} is not an address of this firewall`);
    else {
      const r = lookup(cfg, vr, host);
      const src = from || (r?.iface && ifIp(r.iface));
      say(`PING ${host} (${host}) from ${src || 'no address'} : 56(84) bytes of data.`);
      let ok = false;
      if (r?.iface && !r.nextHop) {
        const h = lab.hosts.find((x) => !x.off && x.segment === segmentOf(r.iface) && x.ip === host);
        const near = l3(cfg).some((i) => i !== r.iface && segmentOf(i) === segmentOf(r.iface) && ifIp(i) === host);
        ok = near || (!!h && (inCidr(src, network(`${h.ip}/${h.prefix}`)) || h.gw === ifIp(r.iface)));
      } else if (r?.nextHop) say('(this lab only answers for directly connected networks)');
      if (ok) for (let i = 1; i <= 3; i++) say(`64 bytes from ${host}: icmp_seq=${i} ttl=64 time=0.${3 + i} ms`);
      say(`\n--- ${host} ping statistics ---\n3 packets transmitted, ${ok ? 3 : 0} received, ${ok ? 0 : 100}% packet loss`);
    }
  } else say(`Unknown command: ${w[0]}. Type help, or ? after a word to see what can follow.`);

  pipes.forEach((p) => {
    const [op, ...rest] = words(p);
    const what = rest.join(' ').replace(/^["']|["']$/g, '').toLowerCase();
    if (op === 'match') out = out.filter((l) => l.toLowerCase().includes(what));
    else if (op === 'except') out = out.filter((l) => !l.toLowerCase().includes(what));
    else out = [`Invalid syntax after |: ${op || ''}. Use match or except.`];
  });
  return { out: out.map((text) => ({ text })), ...extra };
}

/* ---------- tcpdump: what the network card of one machine saw ---------- */

export function capture(host, recent, { peer, port } = {}) {
  const lines = [];
  let t = 0;
  const stamp = () => {
    t += 104729;
    return `09:41:${String(Math.floor(t / 1e6) % 60).padStart(2, '0')}.${String(t % 1e6).padStart(6, '0')}`;
  };
  const say = (s) => lines.push(`${stamp()} ${s}`);
  [...recent].reverse().filter((r) => r.src && (r.src.id === host.id || r.target?.id === host.id)).slice(-6).forEach((r) => {
    const mine = r.src.id === host.id;
    const last = r.sessions[r.sessions.length - 1];
    const reached = r.steps.some((s) => s.stage === 'server');
    if (!mine && !reached) return; // it never got here, and that is the point of looking
    const far = !mine && last ? last.xlate : { src: r.src.ip, dst: r.dst, sport: r.sport, dport: r.flow.port };
    const a = `${far.src}.${far.sport || r.sport || 50122}`;
    const b = `${far.dst}.${far.dport}`;
    if (peer && ![far.src, far.dst].includes(peer)) return;
    if (port && Number(far.dport) !== Number(port)) return;
    const { proto } = r.flow;
    const answered = r.ok || r.status === 'reset' || r.status === 'threat' || (r.status === 'denied' && last?.app !== 'not-applicable');
    const noGw = r.reason === 'gateway' && mine;
    const gwLost = !mine && !r.ok && r.steps.some((s) => s.stage === 'return' && !s.ok) && last && host.gw !== last.egress?.ip?.split('/')[0];
    const tries = answered ? 1 : 3;
    for (let i = 0; i < tries; i++) {
      if (noGw) {
        say(`ARP, Request who-has ${host.gw || '?'} tell ${host.ip}, length 28`);
        continue;
      }
      if (proto === 'tcp') say(`IP ${a} > ${b}: Flags [S], seq 3120457, win 64240, length 0`);
      else if (proto === 'icmp') say(`IP ${far.src} > ${far.dst}: ICMP echo request, id 7, seq ${i + 1}, length 64`);
      else say(`IP ${a} > ${b}: UDP, length 41`);
      if (!mine && gwLost) say(`ARP, Request who-has ${host.gw || '?'} tell ${host.ip}, length 28`);
      else if (!mine && !answered) say(proto === 'icmp' ? `IP ${far.dst} > ${far.src}: ICMP echo reply, id 7, seq ${i + 1}, length 64` : proto === 'tcp' ? `IP ${b} > ${a}: Flags [S.], seq 88120, ack 3120458, win 65160, length 0` : `IP ${b} > ${a}: UDP, length 112`);
    }
    if (answered) {
      if (proto === 'icmp') say(`IP ${far.dst} > ${far.src}: ICMP echo reply, id 7, seq 1, length 64`);
      else if (proto === 'udp') say(`IP ${b} > ${a}: UDP, length 112`);
      else if (r.status === 'reset') say(`IP ${b} > ${a}: Flags [R.], seq 0, ack 3120458, win 0, length 0`);
      else {
        say(`IP ${b} > ${a}: Flags [S.], seq 88120, ack 3120458, win 65160, length 0`);
        say(`IP ${a} > ${b}: Flags [.], ack 1, win 502, length 0`);
        say(r.ok ? `IP ${a} > ${b}: Flags [P.], seq 1:518, ack 1, win 502, length 517` : `IP ${b} > ${a}: Flags [R.], seq 1, ack 518, win 0, length 0`);
      }
    }
  });
  return lines;
}
