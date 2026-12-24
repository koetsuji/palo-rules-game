// Commands an admin types on a machine to find out what works. Each one that opens a
// connection sends it through the running config and turns the result into the error
// message the real tool would print.
import { isIp, toInt } from './ip.js';
import { simulate, resolveTarget, segmentLabel } from './simulate.js';
import { capture } from './cli.js';
import { tr } from '../i18n.js';

export const COMMANDS = {
  ssh: 'ssh wiki01, ssh -p 2222 sftp.partner.example', ping: 'ping 10.10.10.1', curl: 'curl https://www.northpier.example', nc: 'nc -vz db01 5432', traceroute: 'traceroute uat01', nslookup: 'nslookup www.northpier.example',
  smbclient: 'smbclient //file01/share', psql: 'psql -h db01', sftp: 'sftp -P 2222 sftp.partner.example', lpr: 'lpr -H prn-floor1 report.pdf', 'ip addr': 'my address', 'ip route': 'my gateway, and "ip route replace default via ..." to change it', ss: 'ss -tln, what listens here', tcpdump: 'tcpdump -n host 10.10.10.10, what this network card saw lately', whoami: 'who is logged in', clear: 'empty the screen', exit: 'leave this machine',
};

const line = (text, o = {}) => ({ text, ...o });
const short = (h) => (h.user ? h.user.split('\\').pop() : 'admin');
export const prompt = (h, as) => `${as || short(h)}@${h.name.split('.')[0]}:~$`;

// How a failed session looks from the client side.
export function symptom(r) {
  if (r.reason === 'dns') return 'dns';
  if (r.status === 'reset') return 'refused';
  if (r.status === 'threat') return 'reset';
  if (r.status === 'denied') {
    const s = r.sessions[r.sessions.length - 1];
    if (/^reset/.test(s.action)) return 'reset';
    return s.app === 'not-applicable' ? 'timeout' : 'reset'; // App-ID needs the handshake first
  }
  return r.ok ? 'ok' : 'timeout';
}

const args = (l) => (l.match(/"[^"]*"|'[^']*'|\S+/g) || []).map((x) => x.replace(/^['"]|['"]$/g, ''));

export function parseUrl(text) {
  const m = /^(?:(https?):\/\/)?([^/:\s]+)(?::(\d+))?(\/\S*)?$/i.exec(text.trim());
  if (!m) return null;
  const scheme = (m[1] || 'https').toLowerCase();
  return { scheme, host: m[2], port: Number(m[3] || (scheme === 'https' ? 443 : 80)), path: m[4] || '/' };
}

// The application is what the server speaks on that port, when we know the server.
export function webFlow(lab, from, u, payload) {
  const ip = resolveTarget(lab, u.host);
  const h = lab.hosts.find((x) => x.ip === ip);
  const svc = h?.services.find((s) => s.proto === 'tcp' && s.port === u.port);
  const app = svc && !['ssl', 'web-browsing'].includes(svc.app) ? svc.app : u.scheme === 'https' ? 'ssl' : 'web-browsing';
  return { from, to: u.host, app, proto: 'tcp', port: u.port, ...(payload ? { payload } : {}) };
}

export function exec(input, { cfg, lab, host, now, recent = [] }) {
  const a = args(input);
  const cmd = (a[0] || '').toLowerCase();
  const out = [];
  const say = (t, o) => out.push(line(t, o));
  const go = (flow) => simulate(cfg, lab, { from: host.id, ...flow }, now ? { now } : {});
  const ipOf = (n) => resolveTarget(lab, n);
  const done = (extra = {}) => ({ out, ...extra });
  const flag = (f) => {
    const i = a.indexOf(f);
    if (i < 0) return undefined;
    const v = a[i + 1];
    a.splice(i, 2);
    return v;
  };
  const usage = (k) => {
    say(`usage: ${COMMANDS[k]}`, { k: 'dim' });
    return done();
  };

  switch (cmd) {
    case '': return done();
    case 'help': case '?':
      Object.entries(COMMANDS).forEach(([k, v]) => say(`${k.padEnd(12)}${v}`));
      say(tr`Names resolve everywhere in this lab: machine names inside, www.northpier.example for the public website.`, { k: 'dim' });
      return done();
    case 'clear': case 'cls': return done({ clear: true });
    case 'exit': case 'logout': return done({ exit: true });
    case 'whoami': say(host.user || 'admin'); return done();
    case 'hostname': say(host.name); return done();

    case 'ping': {
      flag('-c'); flag('-n');
      const to = a[1];
      if (!to) return usage('ping');
      const ip = ipOf(to);
      if (!ip) { say(`ping: ${to}: Name or service not known`); return done(); }
      const r = go({ to, app: 'ping' });
      say(`PING ${to} (${ip}) 56(84) bytes of data.`);
      const ttl = 64 - r.sessions.length;
      for (let i = 1; i <= 4; i++) if (r.ok) say(`64 bytes from ${ip}: icmp_seq=${i} ttl=${ttl} time=${(0.4 + r.sessions.length * 0.31 + ((i * 7) % 5) / 10).toFixed(2)} ms`, { d: 350 });
      if (!r.ok) say('', { d: 1600 });
      say(`--- ${to} ping statistics ---`);
      say(`4 packets transmitted, ${r.ok ? 4 : 0} received, ${r.ok ? 0 : 100}% packet loss`);
      return done({ result: r });
    }

    case 'ssh': case 'sftp': case 'scp': {
      const port = Number(flag('-p') || flag('-P') || 22);
      const t = a.slice(1).find((x) => !x.startsWith('-'));
      if (!t) return usage(cmd === 'scp' ? 'sftp' : cmd);
      const [user, name] = t.includes('@') ? t.split('@') : [short(host), t];
      if (!ipOf(name)) { say(`ssh: Could not resolve hostname ${name}: Name or service not known`); return done(); }
      const r = go({ to: name, app: 'ssh', proto: 'tcp', port });
      const s = symptom(r);
      if (s === 'ok') {
        if (cmd !== 'ssh') { say(`Connected to ${name}.`, { d: 400 }); say('sftp> bye'); return done({ result: r }); }
        if (!r.target) { say(`Connected to ${name}, the firewall itself. Its command line is in Device, Command Line.`); return done({ result: r }); }
        say(`${user}@${name}: authenticated with your key`, { d: 500, k: 'dim' });
        say(`Welcome to ${r.target.name}. Commands now run from here, "exit" brings you back.`);
        return done({ result: r, enter: r.target, as: user });
      }
      if (s === 'timeout') say(`ssh: connect to host ${name} port ${port}: Connection timed out`, { d: 1800 });
      if (s === 'refused') say(`ssh: connect to host ${name} port ${port}: Connection refused`, { d: 300 });
      if (s === 'reset') say('kex_exchange_identification: read: Connection reset by peer', { d: 500 });
      return done({ result: r });
    }

    case 'curl': case 'wget': {
      const raw = a.slice(1).find((x) => !x.startsWith('-'));
      if (!raw) return usage('curl');
      const u = parseUrl(cmd === 'curl' && !/^https?:/i.test(raw) ? `http://${raw}` : raw);
      if (!u) { say('curl: (3) URL rejected'); return done(); }
      if (!ipOf(u.host)) { say(`curl: (6) Could not resolve host: ${u.host}`); return done(); }
      const r = go(webFlow(lab, host.id, u, /eicar/i.test(u.path) ? 'eicar' : /\.exe$/i.test(u.path) ? 'exe' : ''));
      const s = symptom(r);
      if (s === 'ok') {
        say(`HTTP/1.1 200 OK`, { d: 400 });
        say(`server: ${r.target?.name || u.host}`);
        if (u.scheme === 'https') say(`issuer: ${r.sessions.some((x) => x.decrypted) ? `CN=${cfg.hostname} (the firewall decrypts this session)` : 'CN=Example Public CA'}`);
      }
      if (s === 'timeout') say(`curl: (28) Failed to connect to ${u.host} port ${u.port}: Connection timed out`, { d: 1800 });
      if (s === 'refused') say(`curl: (7) Failed to connect to ${u.host} port ${u.port}: Connection refused`, { d: 300 });
      if (s === 'reset') say('curl: (56) Recv failure: Connection reset by peer', { d: 500 });
      return done({ result: r });
    }

    case 'nc': case 'ncat': case 'netcat': case 'telnet': {
      const udp = a.some((x) => /^-\w*u/.test(x));
      const [name, port] = a.slice(1).filter((x) => !x.startsWith('-'));
      if (!name || !/^\d+$/.test(port || '')) return usage('nc');
      if (!ipOf(name)) { say(`nc: getaddrinfo for host "${name}" port ${port}: Name or service not known`); return done(); }
      const r = go({ to: name, app: udp ? 'unknown-udp' : 'unknown-tcp', proto: udp ? 'udp' : 'tcp', port: Number(port), probe: true });
      const s = symptom(r);
      if (s === 'ok') {
        say(`Connection to ${name} (${ipOf(name)}) ${port} port [${udp ? 'udp' : 'tcp'}/*] succeeded!`, { d: 300 });
        say('The port is open. App-ID has seen no data yet, so a rule can still refuse the application.', { k: 'dim' });
      } else say(`nc: connect to ${name} (${ipOf(name)}) port ${port} (${udp ? 'udp' : 'tcp'}) failed: ${s === 'refused' ? 'Connection refused' : s === 'reset' ? 'Connection reset by peer' : 'Connection timed out'}`, { d: s === 'timeout' ? 1800 : 300 });
      return done({ result: r });
    }

    case 'traceroute': case 'tracert': case 'mtr': {
      const to = a.slice(1).find((x) => !x.startsWith('-'));
      if (!to) return usage('traceroute');
      const ip = ipOf(to);
      if (!ip) { say(`${to}: Name or service not known`); return done(); }
      const r = go({ to, app: 'traceroute' });
      say(`traceroute to ${to} (${ip}), 30 hops max`);
      let n = 0;
      r.sessions.filter((s) => !s.dead).forEach((s) => say(` ${++n}  ${s.ingress.ip.split('/')[0]}  (${s.vsys})`, { d: 300 }));
      if (r.ok) say(` ${++n}  ${ip}  (${r.target?.name || 'firewall'})`, { d: 300 });
      else { say(` ${++n}  * * *`, { d: 700 }); say(` ${++n}  * * *`, { d: 700 }); }
      return done({ result: r });
    }

    case 'nslookup': case 'dig': case 'host': {
      const n = a.slice(1).find((x) => !/^[-@+]/.test(x));
      if (!n) return usage('nslookup');
      const ip = ipOf(n);
      say(ip ? `Name:    ${n}\nAddress: ${ip}` : `** server can't find ${n}: NXDOMAIN`);
      return done();
    }

    case 'ip': case 'ifconfig': case 'ipconfig': case 'route': {
      const what = cmd === 'route' ? 'route' : (a[1] || 'addr');
      if (/^r/.test(what)) {
        const via = a.indexOf('via');
        if (via > 0) {
          const gw = a[via + 1];
          if (!isIp(gw || '')) { say(`Error: inet address is expected rather than "${gw || ''}".`); return done(); }
          if (host.internet) { say('This machine is outside, you cannot change it.'); return done(); }
          say(`default via ${gw} dev eth0`);
          return done({ gateway: gw });
        }
        if (host.gw) say(`default via ${host.gw} dev eth0`);
        if (!host.internet) {
          const size = 2 ** (32 - host.prefix);
          const net = Math.floor(toInt(host.ip) / size) * size;
          say(`${[24, 16, 8, 0].map((s) => Math.floor(net / 2 ** s) % 256).join('.')}/${host.prefix} dev eth0 src ${host.ip}`);
        }
        return done();
      }
      say(`eth0: UP\n    inet ${host.ip}/${host.prefix}\n    on ${segmentLabel(host.segment, lab)}`);
      if (cmd !== 'ip') say(`    gateway ${host.gw || 'none'}`);
      return done();
    }

    case 'ss': case 'netstat':
      say('Proto  Local port  Program');
      host.services.forEach((s) => say(`${s.proto.padEnd(7)}${String(s.port).padEnd(12)}${s.app}`));
      if (!host.services.length) say('nothing listens on this machine', { k: 'dim' });
      return done();

    case 'tcpdump': {
      flag('-i'); flag('-c');
      const after = (k) => a[a.indexOf(k) + 1];
      const peer = a.includes('host') ? ipOf(after('host') || '') : undefined;
      const lines = capture(host, recent, { peer, port: a.includes('port') ? after('port') : undefined });
      say('listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes', { k: 'dim' });
      lines.slice(-40).forEach((l) => say(l, { d: 60 }));
      if (!lines.length) say('Nothing arrived here and nothing left. Repeat the connection first, from this machine or towards it.', { k: 'dim' });
      say(`${lines.length} packets captured`, { k: 'dim' });
      return done();
    }

    case 'smbclient': case 'psql': case 'lpr': case 'mstsc': {
      const SPEC = { smbclient: ['ms-ds-smb', 445, 'NT_STATUS_IO_TIMEOUT', 'smb: \\> dir\n  budget-2026.xlsx\n  contracts'], psql: ['postgres', 5432, 'connection to server timed out', 'psql (16.4)\nstock=#'], lpr: ['hp-jetdirect', 9100, 'printer not responding', 'request id is 214, printing'], mstsc: ['ms-rdp', 3389, 'Remote Desktop cannot connect', 'Remote desktop session opened'] }[cmd];
      const name = (flag('-h') || flag('-H') || a.slice(1).find((x) => /^(\/\/|\/v:)/.test(x)) || a.slice(1).find((x) => !x.startsWith('-')) || '').replace(/^\/\/|^\/v:/, '').split('/')[0];
      if (!name) return usage(COMMANDS[cmd] ? cmd : 'psql');
      if (!ipOf(name)) { say(`${cmd}: ${name}: Name or service not known`); return done(); }
      const r = go({ to: name, app: SPEC[0], proto: 'tcp', port: SPEC[1] });
      const s = symptom(r);
      say(s === 'ok' ? SPEC[3] : s === 'refused' ? `${cmd}: ${name}: Connection refused` : s === 'reset' ? `${cmd}: ${name}: Connection reset by peer` : `${cmd}: ${name}: ${SPEC[2]}`, { d: s === 'timeout' ? 1800 : 400 });
      return done({ result: r });
    }

    default:
      say(`${a[0]}: command not found. Type help for the list.`);
      return done();
  }
}

export const knownNames = (lab) => [...new Set([...lab.hosts.map((h) => h.name), ...lab.hosts.map((h) => h.fqdn).filter(Boolean), '203.0.113.10', '10.10.10.1'])];

// The command a person would type to try this flow, used to suggest something useful.
export function commandFor(flow) {
  const { to, app, port } = flow;
  if (flow.payload === 'eicar') return `curl ${app === 'ssl' ? 'https' : 'http'}://${to}/eicar.com`;
  switch (app) {
    case 'ssl': return `curl https://${to}`;
    case 'web-browsing': return `curl http://${to}`;
    case 'ssh': return port && port !== 22 ? `ssh -p ${port} ${to}` : `ssh ${to}`;
    case 'ping': return `ping ${to}`;
    case 'dns': return `nc -vzu ${to} 53`;
    case 'ms-ds-smb': return `smbclient //${to}/share`;
    case 'postgres': return `psql -h ${to}`;
    case 'hp-jetdirect': return `lpr -H ${to} report.pdf`;
    case 'ms-rdp': return `mstsc /v:${to}`;
    case 'snmp': return `nc -vzu ${to} 161`;
    case 'kerberos': return `nc -vz ${to} 88`;
    default: return `nc -vz ${to} ${port || 443}`;
  }
}
