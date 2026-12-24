import test from 'node:test';
import assert from 'node:assert/strict';
import { baseConfig, baseLab, secRule } from '../src/data/company.js';
import { exec, parseUrl, symptom, webFlow } from '../src/engine/shell.js';
import { simulate } from '../src/engine/simulate.js';
import { SOLUTIONS } from './solutions.js';

const on = (name, line, solve = []) => {
  const cfg = baseConfig();
  const lab = baseLab();
  solve.forEach((s) => SOLUTIONS[s](cfg, lab));
  const r = exec(line, { cfg, lab, host: lab.hosts.find((h) => h.name === name) });
  return { ...r, text: r.out.map((o) => o.text).join('\n') };
};

test('ssh works, times out, is refused, and enters the other machine', () => {
  const ok = on('adm-jump01', 'ssh file01');
  assert.equal(ok.enter.name, 'file01');
  assert.match(on('adm-jump01', 'ssh wiki01').text, /timed out/);
  assert.match(on('pc-dev01', 'ssh uat01').text, /timed out/);
  assert.equal(on('pc-dev01', 'ssh uat01', ['INC-3004']).enter.name, 'uat01');
  assert.match(on('adm-jump01', 'ssh nowhere').text, /Could not resolve/);
});

test('ip route shows and repairs the gateway', () => {
  assert.match(on('wiki01', 'ip route').text, /default via 10.10.50.254/);
  assert.equal(on('wiki01', 'ip route replace default via 10.10.50.1').gateway, '10.10.50.1');
  assert.match(on('wiki01', 'ip route replace default via banana').text, /Error/);
});

test('website by name from outside, after the publishing ticket', () => {
  assert.match(on('visitor', 'curl https://www.northpier.example').text, /timed out/);
  assert.match(on('visitor', 'curl https://www.northpier.example', ['INC-3005']).text, /200 OK/);
  assert.match(on('visitor', 'nslookup www.northpier.example').text, /203\.0\.113\.10/);
});

test('sftp on a custom port', () => {
  assert.match(on('bkp01', 'sftp -P 2222 sftp.partner.example', ['INC-3009']).text, /Connected/);
  assert.match(on('bkp01', 'sftp sftp.partner.example', ['INC-3009']).text, /timed out/);
});

test('nc only proves that the port is open', () => {
  const cfg = baseConfig();
  const lab = baseLab();
  cfg.security.vsys1.unshift(secRule('port-only', { id: 'x', from: ['Management'], to: ['Servers-Infra'], app: ['ssl'], service: ['service-https', 'any'] }));
  const host = lab.hosts.find((h) => h.name === 'adm-jump01');
  assert.match(exec('nc -vz file01 445', { cfg, lab, host }).out[0].text, /succeeded/);
  const smb = exec('smbclient //file01/share', { cfg, lab, host });
  assert.equal(smb.result.ok, false);
});

test('traceroute lists each vsys', () => {
  const t = on('pc-dev01', 'traceroute uat01').text;
  assert.match(t, /\* \* \*/);
  assert.match(on('bkp01', 'ping 10.30.130.1').text, /100% packet loss/);
});

test('browser: decryption changes who signed the certificate, reset for blocked files', () => {
  assert.match(on('pc-finance01', 'curl https://saas.example.com').text, /Example Public CA/);
  assert.match(on('pc-finance01', 'curl https://saas.example.com', ['INC-3017']).text, /the firewall decrypts/);
  assert.match(on('pc-finance01', 'curl https://files.example.org/eicar.com', ['INC-3017']).text, /reset/);
  assert.deepEqual(parseUrl('app01:8443'), { scheme: 'https', host: 'app01', port: 8443, path: '/' });
  const lab = baseLab();
  assert.equal(webFlow(lab, 'pc-dev01', parseUrl('https://app01:8443')).app, 'northpier-wms');
  assert.equal(symptom(simulate(baseConfig(), lab, { from: 'mail01', to: 'web01', app: 'dns' })), 'refused');
});

test('every command in help answers something', () => {
  ['help', 'whoami', 'ss -tln', 'ip addr', 'lpr -H prn-floor1 x', 'psql -h db01', 'ping', 'ssh', 'blah', 'route', 'mstsc /v:dc01', 'telnet dc01 53'].forEach((c) => assert.ok(on('pc-finance01', c).out.length, c));
});
