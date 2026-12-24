import test from 'node:test';
import assert from 'node:assert/strict';
import { baseConfig, baseLab } from '../src/data/company.js';
import { simulate } from '../src/engine/simulate.js';
import { cli, nextWords, capture, counterFor, CLI_COMMANDS } from '../src/engine/cli.js';
import { exec } from '../src/engine/shell.js';
import { makeIncident, seeded } from '../src/engine/incident.js';
import { SOLUTIONS } from './solutions.js';

const cfg = baseConfig();
const lab = baseLab();
const run = (f, c = cfg, l = lab) => simulate(c, l, f);
const go = (line, o = {}) => cli(line, { cfg, lab, ...o }).out.map((x) => x.text).join('\n');

test('arp, with match like on the real box', () => {
  const all = go('show arp all');
  assert.match(all, /ethernet1\/2\.50\s+10\.10\.50\.20\s+00:1b:17/);
  assert.equal(go('show arp all | match 10.10.50.20').split('\n').length, 1);
  const r = run({ from: 'adm-jump01', to: '10.10.50.99', app: 'ssh' });
  assert.match(go('show arp all | match 10.10.50.99', { recent: [r] }), /incomplete/);
});

test('fib lookup shows the missing route of INC-3014', () => {
  assert.match(go('test routing fib-lookup virtual-router vr-corp ip 10.30.130.10'), /via 10\.255\.0\.2/);
  assert.match(go('test routing fib-lookup virtual-router vr-corp ip 10.30.110.10'), /via 10\.255\.0\.3/);
  assert.match(go('test routing fib-lookup virtual-router vr-corp ip 10.10.20.5'), /to host, interface ethernet1\/2\.20/);
});

test('policy match agrees with the simulator', () => {
  const q = 'test security-policy-match from Office-Trust to Interco_Vsys source 10.10.20.62 destination 10.30.140.10 protocol 6 destination-port 22';
  assert.match(go(q), /Block-Office-to-DC; index: 5/);
  const fixed = baseConfig();
  SOLUTIONS['INC-3004'](fixed);
  assert.match(cli(`${q} application ssh`, { cfg: fixed, lab }).out[0].text, /Dev-to-UAT/);
  assert.match(go('test security-policy-match from UAT to Database source 10.30.140.10 destination 10.30.120.10 protocol 6 destination-port 22', { vsys: 'vsys3' }), /interzone-default/);
  assert.match(go('test nat-policy-match from Interco_Vsys to Untrust source 10.10.20.51 destination 198.51.100.20 protocol 6 destination-port 443', { vsys: 'vsys2' }), /Rule matched: Corp-Out/);
});

test('sessions, and one in detail', () => {
  const r = run({ from: 'adm-jump01', to: 'wiki01', app: 'ssh' });
  assert.match(go('show session all', { logs: r.logs }), /incomplete\s+INIT/);
  assert.match(go(`show session id ${r.logs[0].id}`, { logs: r.logs }), /total byte count\(s2c\)\s+: 0/);
  assert.match(go('show session all filter destination 9.9.9.9', { logs: r.logs }), /No Active Sessions/);
});

test('counters show the drops that never reach the traffic log', () => {
  const c = baseConfig();
  c.vrs[2].routes = [];
  const r = run({ from: 'bkp01', to: 'file01', app: 'ssh' }, c);
  assert.equal(r.logs.length, 0);
  assert.match(cli('show counter global filter delta yes severity drop', { cfg: c, lab, counters: { [counterFor(c, r)]: 1 } }).out.map((x) => x.text).join('\n'), /flow_fwd_l3_noroute/);
  assert.equal(counterFor(cfg, run({ from: 'bkp01', to: 'file01', app: 'ssh' })), 'wrong-way');
});

test('tcpdump on wiki01 shows the SYN arriving and the search for a dead gateway', () => {
  const r = run({ from: 'adm-jump01', to: 'wiki01', app: 'ssh' });
  const wiki = lab.hosts.find((h) => h.id === 'wiki01');
  const text = capture(wiki, [r]).join('\n');
  assert.match(text, /10\.10\.10\.10\.\d+ > 10\.10\.50\.30\.22: Flags \[S\]/);
  assert.match(text, /who-has 10\.10\.50\.254 tell 10\.10\.50\.30/);
  const uat = lab.hosts.find((h) => h.id === 'uat01');
  assert.deepEqual(capture(uat, [run({ from: 'pc-dev01', to: 'uat01', app: 'ssh' })]), [], 'blocked by the firewall: the server saw nothing');
  assert.match(exec('tcpdump -ni eth0 port 22', { cfg, lab, host: wiki, recent: [r] }).out.map((o) => o.text).join('\n'), /Flags \[S\]/);
});

test('reply to the wrong vsys: the server answers, so the capture shows SYN and SYN-ACK', () => {
  const r = run({ from: 'bkp01', to: 'file01', app: 'ssh' });
  assert.match(capture(lab.hosts.find((h) => h.id === 'file01'), [r]).join('\n'), /Flags \[S\.\]/);
});

test('completion, help, errors, every command answers', () => {
  assert.deepEqual(nextWords('show arp '), ['all']);
  assert.deepEqual(nextWords('show ro'), ['routing']);
  assert.ok(nextWords('test ').includes('security-policy-match'));
  assert.match(go('show ?'), /session/);
  assert.match(go('banana'), /Unknown command/);
  CLI_COMMANDS.filter((c) => c !== 'exit').forEach((c) => {
    const line = c.replace('<name>', 'ethernet1/2.10').replace('<vr>', 'vr-corp').replace(/<ip>/g, '10.10.50.20').replace(/<zone>/g, 'Management').replace('<port>', '22').replace('<6|17|1>', '6').replace('<app>', 'ssh').replace('<id>', '1').replace(/<vsys1.*>/, 'vsys2');
    const o = go(line);
    assert.ok(o && !/undefined|NaN|\[object/.test(o), `${line}\n${o}`);
  });
});

test('incident of the day: same for everyone, different every day', () => {
  const day = (d) => makeIncident(baseConfig(), baseLab(), seeded(d));
  assert.equal(day('2026-12-24').cause, day('2026-12-24').cause);
  const causes = new Set();
  for (let i = 1; i <= 60; i++) causes.add(day(`2027-01-${i}`).cause);
  assert.ok(causes.size > 35, `${causes.size} different in 60 days`);
});
