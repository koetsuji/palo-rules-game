// Beginner level: a tiny company, sentence-like rules, compiled into the same config
// format the admin level uses. The packets go through the same engine.
import { secRule, natRule, baseConfig } from './company.js';

export const APPS = {
  web: { label: 'the web', app: ['web-browsing', 'ssl', 'dns'], service: ['application-default'], covers: ['ssl', 'web-browsing', 'dns'] },
  files: { label: 'file sharing', app: ['ms-ds-smb'], service: ['application-default'], covers: ['ms-ds-smb'] },
  remote: { label: 'remote control', app: ['ssh'], service: ['application-default'], covers: ['ssh'] },
  db: { label: 'the database', app: ['postgres'], service: ['application-default'], covers: ['postgres'] },
  p443: { label: 'anything on port 443', app: ['any'], service: ['service-https'], covers: null },
  any: { label: 'anything', app: ['any'], service: ['any'], covers: null },
};
export const appName = (a) => ({ ssl: 'the web', 'web-browsing': 'the web', 'ms-ds-smb': 'file sharing', ssh: 'remote control', postgres: 'the database', bittorrent: 'a file sharing app that hides on port 443' }[a] || a);

const svc = (...l) => l.map(([app, proto, port]) => ({ app, proto, port }));
const h = (id, name, ip, zone, kind, services = [], o = {}) => ({ id, name, ip, zone, kind, prefix: 24, gw: `${ip.split('.').slice(0, 3).join('.')}.1`, segment: `port:${zone}`, user: '', services, ...o });
const net = (id, name, ip, kind, services = []) => ({ id, name, ip, zone: 'Internet', kind, prefix: 32, gw: '', segment: 'internet', internet: true, user: '', services });

const WEB = [['ssl', 'tcp', 443], ['web-browsing', 'tcp', 80]];
export const PUBLIC = '203.0.113.10';
export const OWN = '203.0.113.2';

export const WORLDS = {
  one: {
    walls: [{ id: 'fw', name: 'Firewall', zones: ['Office', 'Guests', 'Internet', 'Servers'] }],
    zones: { Office: 'green', Guests: 'amber', Internet: 'red', Servers: 'blue' },
    nets: { Office: ['fw', '10.0.1.1/24'], Guests: ['fw', '10.0.2.1/24'], Servers: ['fw', '10.0.3.1/24'], Internet: ['fw', `${OWN}/28`] },
    hosts: [
      h('lena', "Lena's laptop", '10.0.1.10', 'Office', 'pc', svc(['ms-rdp', 'tcp', 3389], ['ssh', 'tcp', 22])),
      h('guest', "Visitor's phone", '10.0.2.30', 'Guests', 'phone'),
      h('shop', 'Web shop', '10.0.3.10', 'Servers', 'server', svc(...WEB, ['ssh', 'tcp', 22])),
      h('files', 'File server', '10.0.3.20', 'Servers', 'server', svc(['ms-ds-smb', 'tcp', 445], ['ssh', 'tcp', 22])),
      net('news', 'News site', '198.51.100.20', 'internet', svc(...WEB)),
      net('customer', 'Customer', '198.51.100.77', 'pc'),
      net('stranger', 'Stranger', '198.51.100.99', 'pc', svc(['bittorrent', 'tcp', 443])),
    ],
  },
  two: {
    walls: [{ id: 'fw', name: 'Office firewall', zones: ['Office', 'Link'] }, { id: 'dc', name: 'Data center firewall', zones: ['Link', 'Data center'] }],
    zones: { Office: 'green', Link: 'gray', 'Data center': 'purple' },
    nets: { Office: ['fw', '10.0.1.1/24'], Link: ['fw', '10.0.9.1/29'], 'Data center': ['dc', '10.0.5.1/24'] },
    link: ['10.0.9.1', '10.0.9.2'],
    hosts: [
      h('lena', "Lena's laptop", '10.0.1.10', 'Office', 'pc'),
      h('db', 'Stock database', '10.0.5.10', 'Data center', 'server', svc(['postgres', 'tcp', 5432], ['ssh', 'tcp', 22])),
    ],
  },
};

const rule = (action, app, from, to) => ({ id: `${action}-${app}-${from}-${to}`, action, app, from, to });
export const emptyNat = { hide: { Office: true, Guests: false, Servers: false }, publish: '' };

/* ---------- compile to a real config ---------- */

export function compile(world, state) {
  const w = WORLDS[world];
  const cfg = baseConfig();
  const two = w.walls.length > 1;
  const iface = (name, ip, vsys, zone, tag = '') => ({ name, kind: 'layer3', tag, ip, vsys, zone, vr: vsys, mgmt: '', up: true });
  Object.assign(cfg, {
    vsys: w.walls.map((x) => ({ id: x.id, name: x.name })),
    zones: w.walls.flatMap((x) => x.zones.map((name) => ({ vsys: x.id, name, color: w.zones[name] }))),
    addresses: [], addressGroups: [], edls: [], services: [], serviceGroups: [], appGroups: [], appFilters: [], apps: [],
    security: {}, nat: {}, pbf: {}, decryption: {}, defaultRules: {}, vrs: w.walls.map((x) => ({ name: x.id, routes: [] })),
  });
  cfg.interfaces = Object.entries(w.nets).map(([z, [v, ip]]) => iface(z, ip, v, z, z === 'Link' ? '900' : ''));
  if (two) {
    cfg.interfaces.push(iface('Link2', `${w.link[1]}/29`, 'dc', 'Link', '900'));
    cfg.vrs[0].routes.push({ name: 'to-dc', dest: '10.0.5.0/24', nhType: 'ip', nextHop: w.link[1] });
    cfg.vrs[1].routes.push({ name: 'to-office', dest: '10.0.1.0/24', nhType: 'ip', nextHop: w.link[0] });
  } else cfg.vrs[0].routes.push({ name: 'internet', dest: '0.0.0.0/0', nhType: 'ip', nextHop: '203.0.113.1' });
  w.walls.forEach(({ id }) => {
    cfg.pbf[id] = [];
    cfg.decryption[id] = [];
    cfg.nat[id] = [];
    cfg.defaultRules[id] = { intra: {}, inter: { logEnd: true } };
    cfg.security[id] = (state.rules[id] || []).map((r) => {
      const [zone, hostId] = r.to.split('/');
      const host = w.hosts.find((x) => x.id === hostId);
      return secRule(r.id, {
        id: r.id, action: r.action, from: [r.from === 'Anywhere' ? 'any' : r.from], to: [zone === 'Anywhere' ? 'any' : zone],
        dst: host ? [host.ip, ...(state.nat.publish === host.id ? [PUBLIC] : [])] : ['any'], app: APPS[r.app].app, service: APPS[r.app].service,
      });
    });
  });
  if (!two) {
    const hidden = Object.keys(state.nat.hide).filter((z) => state.nat.hide[z]);
    const pub = w.hosts.find((x) => x.id === state.nat.publish);
    if (pub) cfg.nat.fw.push(natRule('publish', { id: 'publish', from: ['any'], to: 'Internet', dst: [PUBLIC], dType: 'static', dAddr: pub.ip }));
    if (hidden.length) cfg.nat.fw.push(natRule('hide', { id: 'hide', from: hidden, to: 'Internet', sType: 'dipp', sIf: 'Internet' }));
  }
  return cfg;
}

export const labFor = (world) => ({ isp: { ip: '203.0.113.1', net: '203.0.113.0/28', segment: 'port:Internet' }, vlans: [{ tag: 900, name: 'link' }], hosts: WORLDS[world].hosts });

/* ---------- lessons ---------- */

const T = (who, to, app, label, want, port) => ({ flow: { from: who, to, app, ...(port ? { port, proto: 'tcp' } : {}) }, label, want });
const lena2news = T('lena', 'news', 'ssl', 'Lena opens the news site', true);

export const LESSONS = [
  {
    id: 'closed', fix: 'rules',
    hints: ['Lena is in the Office. The news site is on the Internet. A rule needs both, plus what she uses.', 'Press Add a rule. It already reads: Allow the web from Office to Internet. Send both packets again.'], title: 'Everything starts closed', who: 'Lena, Office',
    story: 'My laptop is new and I cannot open any website. Can you let me out?',
    idea: 'A firewall splits the network into zones, like rooms with doors. Going from one room to another is forbidden until a rule says yes.',
    todo: 'Send the packet once to see it fail. Then add a rule that allows the web from Office to Internet.',
    start: { rules: { fw: [] } }, tests: [lena2news, T('guest', 'news', 'ssl', 'A visitor opens the news site', false)],
    takeaway: 'No rule means no. You open only what somebody asked for: Lena can browse, the visitor still cannot.', term: 'The last line, "everything else is blocked", is called interzone-default.',
  },
  {
    id: 'answers', fix: 'rules',
    hints: ['Read rule 2 aloud. Who starts the conversation in it?', 'Delete rule 2 with the bin. Lena keeps browsing, because answers follow rule 1.'], title: 'Answers come back alone', who: 'Your predecessor, in a note',
    story: 'I added a rule from Internet to Office, because the websites have to answer us, right?',
    idea: 'The firewall remembers every conversation it allowed. The answer belongs to that conversation, so it needs no rule.',
    todo: 'Remove the rule that is not needed, then check that Lena still browses and strangers stay out.',
    start: { rules: { fw: [rule('allow', 'web', 'Office', 'Internet'), rule('allow', 'any', 'Internet', 'Office')] }, nat: { publish: 'lena' } },
    fixNat: true,
    tests: [lena2news, T('stranger', PUBLIC, 'ssh', "A stranger tries to control Lena's laptop", false)],
    takeaway: 'A rule is about who starts the conversation. Letting the Internet start conversations with the office is how laptops get taken over.', term: 'This memory is called the session table. It makes the firewall stateful.',
  },
  {
    id: 'narrow', fix: 'rules',
    hints: ['Rule 2 gives visitors two things too many: every place, and every application.', 'In rule 2, change anything to the web, and Anywhere to Internet.'], title: 'Only what is needed', who: 'Security audit',
    story: 'Visitors on the guest Wi-Fi can open our file server. They should only get websites.',
    idea: 'A rule has four parts: from where, to where, using what, and yes or no. The wider each part, the more you give away.',
    todo: 'Change the guest rule so it allows the web to the Internet, and nothing else.',
    start: { rules: { fw: [rule('allow', 'web', 'Office', 'Internet'), rule('allow', 'any', 'Guests', 'Anywhere')] }, nat: { hide: { Guests: true } } },
    tests: [T('guest', 'news', 'ssl', 'A visitor opens the news site', true), T('guest', 'files', 'ms-ds-smb', 'A visitor opens the file server', false)],
    takeaway: '"Anywhere" includes your own servers. Write rules for what people need, not for what makes the ticket go away.', term: 'This habit is called least privilege.',
  },
  {
    id: 'order', fix: 'rules',
    hints: ['The file server is one of the Servers. Which rule does the firewall meet first?', 'Press the up arrow on rule 3, so it sits above the block.'], title: 'The first match wins', who: 'Lena, Office',
    story: 'I was told I have access to the file server. There is even a rule for it. It is still blocked.',
    idea: 'The firewall reads the rules from the top and stops at the first one that fits. Rules below that one are never read.',
    todo: 'Put the precise rule above the general one.',
    start: { rules: { fw: [rule('allow', 'web', 'Office', 'Internet'), rule('deny', 'any', 'Office', 'Servers'), rule('allow', 'files', 'Office', 'Servers/files')] } },
    tests: [T('lena', 'files', 'ms-ds-smb', 'Lena opens the file server', true), T('lena', 'shop', 'ssh', 'Lena takes remote control of the web shop', false)],
    takeaway: 'Exceptions go on top, broad rules go below. Order matters as much as content.', term: 'When a rule can never match because of one above it, it is shadowed.',
  },
  {
    id: 'snat', fix: 'desk',
    hints: ['The packet reaches the news site. Look at the address it arrives from.', 'At the address desk, tick Guests.'], title: 'An address that can get an answer', who: 'Reception',
    story: 'The guest Wi-Fi is allowed to browse, but pages never load. No error, just waiting.',
    idea: 'Addresses like 10.0.2.30 only exist inside. A website cannot answer them. On the way out the firewall has to replace them with its own public address.',
    todo: 'The rule is fine. Send the packet and watch where it gets lost. Then use the address desk.',
    start: { rules: { fw: [rule('allow', 'web', 'Office', 'Internet'), rule('allow', 'web', 'Guests', 'Internet')] } }, nat: true,
    tests: [T('guest', 'news', 'ssl', 'A visitor opens the news site', true), lena2news],
    takeaway: 'Allowed is not the same as working. If the question leaves and no answer returns, think about addresses.', term: 'Source NAT. Log entries for this problem say allow, then aged-out.',
  },
  {
    id: 'dnat', fix: 'desk',
    hints: ['Nobody answers at the public address. The address desk decides who takes those calls.', 'Forward the public address to Web shop. Then add a rule: Allow the web from Internet to Web shop.'], title: 'Open the shop', who: 'Marketing',
    story: `Our web shop is ready. Customers will call ${PUBLIC}. Nothing answers there yet.`,
    idea: 'The shop has an inside address, 10.0.3.10, that nobody outside can call. The firewall has to take calls for the public address and pass them on.',
    todo: 'Two steps: forward the public address to the web shop, and allow the web from Internet to the web shop only.',
    start: { rules: { fw: [rule('allow', 'web', 'Office', 'Internet')] } }, nat: true,
    tests: [T('customer', PUBLIC, 'ssl', 'A customer opens the shop', true), T('stranger', PUBLIC, 'ssh', 'A stranger tries remote control on the shop', false)],
    takeaway: 'Forwarding the address does not open the door, and opening the door does not forward the address. You need both.', term: 'Destination NAT, plus a security rule.',
  },
  {
    id: 'appid', fix: 'rules',
    hints: ['Both packets use port 443. The rule cannot tell them apart. What can?', 'In rule 1, change anything on port 443 to the web.'], title: 'A port is not an application', who: 'Security audit',
    story: 'Someone in the office uses a file sharing app that hides on port 443, the port of secure websites. The firewall lets it through.',
    idea: 'A port is only a number on the envelope, and any program can write any number. A modern firewall opens the envelope and recognises the application.',
    todo: 'The rule allows anything on port 443. Make it allow the web instead.',
    start: { rules: { fw: [rule('allow', 'p443', 'Office', 'Internet')] } },
    tests: [lena2news, T('lena', 'stranger', 'bittorrent', 'File sharing app on port 443', false, 443)],
    takeaway: 'Allow applications, not port numbers. Then nothing can sneak through by using a well known port.', term: 'App-ID. The setting that ties an application to its usual port is application-default.',
  },
  {
    id: 'two', fix: 'rules',
    hints: ['The first firewall says yes. Follow the packet across the link.', 'In the data center firewall, add a rule: Allow the database from the link to Data center.'], title: 'Two firewalls, two decisions', who: 'Lena, Office', world: 'two',
    story: 'I need the stock database. It sits in the data center, behind a second firewall. My side is open, they say.',
    idea: 'Large companies split one box into several firewalls. Each has its own zones and its own rules, and a link connects them. A packet has to convince every firewall on its path.',
    todo: 'Send it and see which firewall refuses. Then add the missing rule there.',
    start: { rules: { fw: [rule('allow', 'db', 'Office', 'Link/db')], dc: [] } },
    tests: [T('lena', 'db', 'postgres', 'Lena reads the stock database', true), T('lena', 'db', 'ssh', 'Lena takes remote control of the database server', false)],
    takeaway: 'One conversation, one rule per firewall on the way. Look at both logs before you say "my side is open".', term: 'Virtual systems, or vsys. The link between them is the interco, here a VLAN.',
  },
];

export const FREE = {
  id: 'free', title: 'Free play', who: '', free: true, nat: true,
  story: 'Everything is unlocked. Pick who talks to whom, change the rules, break things.',
  start: { rules: { fw: [rule('allow', 'web', 'Office', 'Internet'), rule('allow', 'files', 'Office', 'Servers/files')] } }, tests: [],
};

export const startState = (l) => ({
  rules: JSON.parse(JSON.stringify(l.start.rules)),
  nat: { hide: { ...emptyNat.hide, ...(l.start.nat?.hide || {}) }, publish: l.start.nat?.publish || '' },
});

/* ---------- the trip in plain words ---------- */

const place = (z) => ({ Internet: 'the Internet', Link: 'the link' }[z] || z);
export const sentence = (r, world) => {
  const [z, id] = r.to.split('/');
  const host = WORLDS[world].hosts.find((x) => x.id === id);
  return `${r.action === 'allow' ? 'Allow' : 'Block'} ${APPS[r.app].label} from ${place(r.from)} to ${host ? host.name : place(z)}`;
};

function reason(r, s, flow, world) {
  const [z, id] = r.to.split('/');
  if (r.from !== 'Anywhere' && r.from !== s.from) return `this one is about traffic from ${place(r.from)}`;
  if (z !== 'Anywhere' && z !== s.to) return `this one is about traffic to ${place(z)}`;
  const host = WORLDS[world].hosts.find((x) => x.id === id);
  if (host && host.ip !== s.xlate.dst) return `this one is only for ${host.name}`;
  return `this one is about ${APPS[r.app].label}`;
}

export function story(res, state, world) {
  const out = [];
  const { flow, src, target, sessions } = res;
  const to = target?.name || flow.to;
  let n = -1;
  const S = () => sessions[n];
  const push = (o) => out.push({ from: S() && o.after ? S().xlate.src : S()?.orig.src || src.ip, ...o });
  res.steps.forEach((s) => {
    if (s.stage === 'host') {
      push(s.ok ? { at: 'src', ok: true, title: `${src.name} sends a packet`, text: `On the envelope: from ${src.ip}, to ${res.dst}. Inside: ${appName(flow.app)}.` } : { at: 'src', ok: false, title: s.title, text: s.detail });
    } else if (s.stage === 'ingress') {
      n++;
      push({ at: `fw${n}`, light: 0, ok: true, title: `It enters from ${place(S().from)}`, text: n ? 'The second firewall knows nothing about the first decision. It starts again: which door did this come through?' : `The firewall first asks which door it came through. The answer is the zone ${S().from}.` });
    } else if (s.stage === 'route') {
      push(s.ok ? { at: `fw${n}`, light: 1, ok: true, title: `It wants to go to ${place(s.zone)}`, text: res.dst === PUBLIC ? `${PUBLIC} is a public address, so at first it looks like it belongs to the Internet side.` : `The firewall looks up which door leads to ${res.dst}. That is ${place(s.zone)}.` } : { at: `fw${n}`, light: 1, ok: false, title: s.title, text: s.detail });
    } else if (s.stage === 'nat') {
      const x = S().xlate;
      const o = S().orig;
      if (x.dst !== o.dst) push({ at: `fw${n}`, light: 3, ok: true, nat: 'publish', title: 'The destination is rewritten', text: `The address desk forwards ${o.dst} to ${to}, ${x.dst}. So the packet really goes to ${place(S().to)}.` });
      if (x.src !== o.src) push({ at: `fw${n}`, light: 3, ok: true, nat: 'hide', after: true, title: 'The sender is rewritten', text: `If a rule allows it, the packet will leave with the public address ${x.src} instead of ${o.src}.` });
    } else if (s.stage === 'policy') {
      const wall = WORLDS[world].walls[n];
      const list = state.rules[wall.id] || [];
      const hit = list.findIndex((r) => r.id === S().ruleId);
      const read = list.slice(0, hit < 0 ? list.length : hit + 1).map((r, i) => ({ id: r.id, text: sentence(r, world), hit: i === hit, why: i === hit ? 'this fits, stop reading' : reason(r, S(), flow, world) }));
      const ok = S().action === 'allow';
      push({
        at: `fw${n}`, light: 2, ok, wall: wall.id, read, hit: hit < 0 ? 'default' : list[hit].id,
        title: hit < 0 ? 'No rule fits, so it is blocked' : ok ? `Rule ${hit + 1} says yes` : `Rule ${hit + 1} says no`,
        text: hit < 0 ? (list.length ? 'The firewall read every rule and none fits. The last line blocks everything else.' : 'There is no rule at all. The last line blocks everything.') : hit ? `The firewall read from the top and skipped ${hit === 1 ? 'one rule' : `${hit} rules`} before this one.` : 'It is the first rule in the list, so the reading stops at once.',
      });
    } else if (s.stage === 'link') {
      push({ at: 'link', ok: true, title: 'It crosses the link', text: 'The first firewall is done. The packet travels to the second one.' });
    } else if (s.stage === 'internet') {
      push({ at: n < 0 ? 'src' : 'dst', ok: false, title: `Nobody answers at ${res.dst}`, text: `The firewall owns this public address, but nobody told it where to send the calls. The address desk is empty.` });
    } else if (s.stage === 'server') {
      push({ at: 'dst', after: true, ok: s.ok, title: s.ok ? `${to} gets it` : `${to} refuses`, text: s.ok ? `It arrives from ${S() ? S().xlate.src : src.ip}, and ${to} answers to that address.` : 'The packet arrived, but this machine does not offer that service.' });
    } else if (s.stage === 'return') {
      push(s.ok ? (res.ok ? { at: 'src', back: true, ok: true, title: 'The answer comes back', text: 'The firewall remembers this conversation and lets the answer in. No rule needed.' } : { at: 'src', ok: false, title: 'The refusal comes back', text: `The firewall did its part. ${to} has no program listening for ${appName(flow.app)}.` })
        : { at: 'dst', after: true, ok: false, title: 'The answer gets lost', text: `${to} answers to ${S().xlate.src}. That address only exists inside your company, so the Internet has nowhere to deliver it.` });
    } else if (s.stage === 'l2' && s.ok === false) push({ at: 'dst', ok: false, title: s.title, text: s.detail });
  });
  return out;
}
