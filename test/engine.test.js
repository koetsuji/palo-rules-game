import test from 'node:test';
import assert from 'node:assert/strict';
import { baseConfig, baseLab, secRule, natRule } from '../src/data/company.js';
import { simulate, lookup } from '../src/engine/simulate.js';
import { validate, references, rename, diff, clone } from '../src/engine/config.js';
import { matchTagFilter } from '../src/engine/resolve.js';
import { inRanges, invert, literalRanges, network } from '../src/engine/ip.js';
import { parseFilter } from '../src/engine/filter.js';

const run = (cfg, flow, lab = baseLab()) => simulate(cfg, lab, flow);

test('ip maths', () => {
  assert.equal(network('10.10.20.51/24'), '10.10.20.0/24');
  assert.ok(inRanges('255.255.255.255', literalRanges('0.0.0.0/0')));
  assert.ok(!inRanges('10.1.1.1', invert(literalRanges('10.0.0.0/8'))));
  assert.ok(inRanges('11.0.0.0', invert(literalRanges('10.0.0.0/8'))));
});

test('longest prefix wins, connected before static', () => {
  const c = baseConfig();
  assert.equal(lookup(c, 'vr-corp', '10.30.110.10').name, 'dc-app');
  assert.equal(lookup(c, 'vr-corp', '10.10.20.9').kind, 'connected');
  assert.equal(lookup(c, 'vr-corp', '8.8.8.8').name, 'default');
});

test('office reaches the Internet through two vsys with source NAT', () => {
  const r = run(baseConfig(), { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' });
  assert.equal(r.status, 'allowed', r.summary);
  assert.deepEqual(r.sessions.map((s) => s.vsys), ['vsys1', 'vsys2']);
  assert.equal(r.sessions[1].xlate.src, '203.0.113.2');
  assert.deepEqual(r.logs.map((l) => l.rule), ['Office-to-Internet', 'Corp-Web-Out']);
});

test('hosts in one VLAN never touch the firewall', () => {
  const r = run(baseConfig(), { from: 'pc-finance01', to: 'pc-dev01', app: 'ping' });
  assert.equal(r.reason, 'l2');
  assert.equal(r.logs.length, 0);
});

test('missing source NAT looks like allow and aged-out', () => {
  const r = run(baseConfig(), { from: 'dc01', to: 'dns.example.net', app: 'dns' });
  assert.equal(r.reason, 'aged-out');
  assert.ok(r.logs.every((l) => l.action === 'allow' && l.end === 'aged-out' && l.recv === 0));
});

test('a wrong gateway on the server gives incomplete and 0 bytes received', () => {
  const r = run(baseConfig(), { from: 'adm-jump01', to: 'wiki01', app: 'ssh' });
  assert.equal(r.logs[0].app, 'incomplete');
  assert.equal(r.logs[0].recv, 0);
});

test('missing return route sends the reply to the wrong vsys', () => {
  const r = run(baseConfig(), { from: 'bkp01', to: 'file01', app: 'ssh' });
  assert.equal(r.ok, false);
  assert.match(r.summary, /vr-corp.*(proper return route|route de retour)/);
});

test('application-default refuses the right app on the wrong port', () => {
  const r = run(baseConfig(), { from: 'adm-jump01', to: 'file01', app: 'ssh', port: 2222 });
  assert.equal(r.status, 'denied');
  assert.equal(r.logs[0].app, 'not-applicable');
});

test('right port, wrong application is denied after App-ID', () => {
  const c = baseConfig();
  c.security.vsys1.find((r) => r.name === 'TEMP-guest-fix').disabled = true;
  const r = run(c, { from: 'pc-finance01', to: 'saas.example.com', app: 'bittorrent', proto: 'tcp', port: 443 });
  assert.equal(r.status, 'denied');
  assert.equal(r.logs[0].app, 'bittorrent');
});

test('a deny that names an application does not stop other applications', () => {
  const c = baseConfig();
  c.security.vsys1.unshift(secRule('No-P2P', { id: 'x', app: ['bittorrent'], service: ['any'], action: 'deny' }));
  assert.equal(run(c, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }).ok, true);
});

test('destination NAT: security sees the public address and the final zone', () => {
  const c = baseConfig();
  c.nat.vsys2.push(natRule('in', { id: 'n', from: ['Untrust'], to: 'Untrust', dst: ['web01-public'], dType: 'static', dAddr: 'web01' }));
  const wrong = clone(c);
  wrong.security.vsys2.push(secRule('w', { id: 'w', from: ['Untrust'], to: ['DMZ'], dst: ['web01'], app: ['ssl'] }));
  assert.equal(run(wrong, { from: 'visitor', to: '203.0.113.10', app: 'ssl' }).status, 'denied');
  const wrongZone = clone(c);
  wrongZone.security.vsys2.push(secRule('w', { id: 'w', from: ['Untrust'], to: ['Untrust'], dst: ['web01-public'], app: ['ssl'] }));
  assert.equal(run(wrongZone, { from: 'visitor', to: '203.0.113.10', app: 'ssl' }).status, 'denied');
  c.security.vsys2.push(secRule('w', { id: 'w', from: ['Untrust'], to: ['DMZ'], dst: ['web01-public'], app: ['ssl'] }));
  assert.equal(run(c, { from: 'visitor', to: '203.0.113.10', app: 'ssl' }).ok, true);
});

test('without a NAT rule nobody answers for a spare public address', () => {
  assert.equal(run(baseConfig(), { from: 'visitor', to: '203.0.113.10', app: 'ssl' }).reason, 'arp');
});

test('bidirectional static NAT works from both sides', () => {
  const c = baseConfig();
  c.nat.vsys2.unshift(natRule('static', { id: 'n', from: ['DMZ'], to: 'Untrust', src: ['web01'], sType: 'static-ip', sAddr: ['web01-public'], biDir: true }));
  c.security.vsys2.push(secRule('in', { id: 'a', from: ['Untrust'], to: ['DMZ'], dst: ['web01-public'], app: ['ssl'] }));
  c.security.vsys2.push(secRule('out', { id: 'b', from: ['DMZ'], to: ['Untrust'], src: ['web01'], app: ['ssl'] }));
  assert.equal(run(c, { from: 'visitor', to: '203.0.113.10', app: 'ssl' }).ok, true);
  const out = run(c, { from: 'web01', to: 'saas.example.com', app: 'ssl' });
  assert.equal(out.sessions[0].xlate.src, '203.0.113.10');
  assert.equal(out.ok, true);
});

test('U-turn inside one subnet needs source NAT too', () => {
  const c = baseConfig();
  const lab = baseLab();
  lab.hosts.push({ ...lab.hosts.find((h) => h.name === 'mail01'), id: 'x', name: 'dmz-client', ip: '10.20.60.99' });
  c.nat.vsys2.unshift(natRule('u', { id: 'n', from: ['DMZ'], to: 'Untrust', dst: ['web01-public'], dType: 'static', dAddr: 'web01' }));
  const flow = { from: 'dmz-client', to: '203.0.113.10', app: 'ssl' };
  assert.match(run(c, flow, lab).summary, /bypasses the firewall|contourne le pare-feu/);
  Object.assign(c.nat.vsys2[0], { sType: 'dipp', sIf: 'ethernet1/3.60' });
  assert.equal(run(c, flow, lab).ok, true);
});

test('port translation reaches the translated port', () => {
  const c = baseConfig();
  c.nat.vsys2.push(natRule('in', { id: 'n', from: ['Untrust'], to: 'Untrust', dst: ['web01-public'], service: 'tcp-8443', dType: 'static', dAddr: 'web01', dPort: '443' }));
  c.security.vsys2.push(secRule('w', { id: 'w', from: ['Untrust'], to: ['DMZ'], dst: ['web01-public'], app: ['ssl'], service: ['tcp-8443'] }));
  assert.equal(run(c, { from: 'visitor', to: '203.0.113.10', app: 'ssl', port: 8443 }).ok, true);
});

test('policy based forwarding can discard and redirect', () => {
  const c = baseConfig();
  c.pbf.vsys1.push({ id: 'p', name: 'drop', from: ['Office-Trust'], src: ['any'], dst: ['198.51.100.20'], service: 'any', action: 'discard' });
  assert.equal(run(c, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }).reason, 'discard');
});

test('interface without zone drops everything', () => {
  const c = baseConfig();
  c.interfaces.find((i) => i.name === 'ethernet1/2.20').zone = '';
  assert.equal(run(c, { from: 'pc-finance01', to: 'dc01', app: 'dns' }).reason, 'no-zone');
});

test('commit check finds shadowed rules and broken references', () => {
  const c = baseConfig();
  assert.ok(validate(c).warnings.some((w) => /Dev-to-UAT/.test(w.where) && w.kind === 'shadow' && w.text.includes('Block-Office-to-DC')));
  c.security.vsys1[0].to = ['Nowhere'];
  assert.ok(validate(c).errors.some((e) => /Nowhere/.test(e.text)));
});

test('rename follows references, delete is guarded by them', () => {
  const c = baseConfig();
  const o = c.addresses.find((a) => a.name === 'net-office');
  assert.ok(references(c, 'addresses', o).length >= 4);
  rename(c, 'addresses', o, 'lan-office');
  o.name = 'lan-office';
  assert.ok(c.nat.vsys2[0].src.includes('lan-office'));
  assert.deepEqual(validate(c).errors, []);
});

test('diff reports adds, edits and moves', () => {
  const a = baseConfig();
  const b = clone(a);
  b.security.vsys1.reverse();
  b.hostname = 'X';
  b.addresses.push({ name: 'n', loc: 'shared', type: 'ip-netmask', value: '1.1.1.1', tags: [] });
  assert.deepEqual(diff(a, b).map((d) => d.op).sort(), ['add', 'edit', 'move']);
});

test('tag filters', () => {
  assert.ok(matchTagFilter("'a' and ('b' or 'c')", ['a', 'c']));
  assert.ok(!matchTagFilter("'a' and 'b'", ['a']));
});

test('log filter syntax', () => {
  const row = { src: '10.10.20.51', dst: '192.0.2.66', from: 'Office-Trust', to: 'Interco_Vsys', dport: 443, app: 'ssl', action: 'allow', rule: 'x', vsys: 'vsys1', end: 'tcp-fin', user: '', proto: 'tcp' };
  assert.ok(parseFilter('( addr.src in 10.10.20.0/24 ) and ( port.dst eq 443 )').test(row));
  assert.ok(!parseFilter('( action neq allow ) or ( zone.src eq DMZ )').test(row));
  assert.ok(parseFilter('not ( app eq ssh )').test(row));
  assert.ok(parseFilter('( banana eq 3 )').error);
});

test('URL allow-list: names, wildcards, plain addresses, rename and shadowing', () => {
  const c = baseConfig();
  c.urlCats.push({ name: 'git', loc: 'shared', entries: ['*.github.com'], desc: '' });
  c.security.vsys1.find((r) => r.name === 'CI-to-Internet').url = ['git'];
  const go = (to) => run(c, { from: 'ci01', to, app: 'ssl' });
  assert.equal(go('api.github.com').ok, true);
  assert.equal(go('github.com').ok, false);
  assert.equal(go('saas.example.com').status, 'denied');
  assert.equal(go('198.51.100.22').ok, false, 'by address there is no name to match');
  assert.equal(go('saas.example.com').logs[0].app, 'ssl', 'the handshake happens before the name is seen');
  const o = c.urlCats.find((u) => u.name === 'git');
  assert.deepEqual(references(c, 'urlCats', o), ['vsys1 security rule CI-to-Internet']);
  rename(c, 'urlCats', o, 'code');
  o.name = 'code';
  assert.deepEqual(validate(c).errors, []);
  assert.equal(go('api.github.com').ok, true);
});

test('URL filtering profile: block all, allow one custom category', () => {
  const c = baseConfig();
  c.urlCats.push({ name: 'git', loc: 'shared', entries: ['github.com'], desc: '' });
  c.urlProfiles.push({ name: 'only-git', loc: 'shared', categories: { git: 'allow', 'business-and-economy': 'block', 'computer-and-internet-info': 'block' } });
  c.security.vsys1.find((r) => r.name === 'CI-to-Internet').profile = { mode: 'profiles', url: 'only-git' };
  assert.equal(run(c, { from: 'ci01', to: 'github.com', app: 'ssl' }).ok, true);
  assert.equal(run(c, { from: 'ci01', to: 'api.github.com', app: 'ssl' }).status, 'threat');
  assert.equal(run(c, { from: 'ci01', to: 'saas.example.com', app: 'ssl' }).status, 'threat');
});
