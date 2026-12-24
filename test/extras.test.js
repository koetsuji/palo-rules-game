import test from 'node:test';
import assert from 'node:assert/strict';
import { english } from '../src/i18n.js';
import { baseConfig, baseLab, secRule } from '../src/data/company.js';
import { TICKETS } from '../src/data/tickets.js';
import { makeIncident, judgeIncident } from '../src/engine/incident.js';
import { practice, newFindings } from '../src/engine/practice.js';
import { commandFor, exec } from '../src/engine/shell.js';
import { simulate } from '../src/engine/simulate.js';
import { SOLUTIONS } from './solutions.js';

const seeded = (s) => () => {
  s = (s * 16807) % 2147483647;
  return s / 2147483647;
};

test('300 random incidents: always noticeable, always fixable, cause always readable', () => {
  const solved = baseConfig();
  const lab2 = baseLab();
  TICKETS.forEach((t) => SOLUTIONS[t.id](solved, lab2));
  const causes = new Set();
  for (let i = 1; i <= 300; i++) {
    const [cfg, lab] = i % 2 ? [baseConfig(), baseLab()] : [solved, lab2];
    const inc = makeIncident(cfg, lab, seeded(i * 7919));
    assert.ok(inc, `seed ${i}`);
    assert.equal(judgeIncident(inc, inc.cfg, inc.lab).ok, false, 'must be broken');
    assert.equal(judgeIncident(inc, cfg, lab).ok, true, 'the original config must close it');
    assert.ok(!/undefined/.test(inc.cause + inc.text), inc.cause);
    causes.add(inc.cause.replace(/[\d.]+/g, '').slice(0, 24));
  }
  assert.ok(causes.size > 25, `only ${causes.size} different causes`);
});

test('best practice check finds what the audit would find', () => {
  const list = practice(baseConfig());
  const has = (name, t) => list.some((f) => f.name === name && t.test(english(f.title)));
  assert.ok(has('TEMP-guest-fix', /Any application on any port/));
  assert.ok(has('Dev-to-UAT', /never matches/));
  assert.ok(has('Corp-Web-Out', /without security profiles/));
  assert.ok(has('interzone-default', /does not log/));
  assert.equal(list[0].sev, 'high');
});

test('only your own sloppy rules are reported after a ticket', () => {
  const c = baseConfig();
  assert.deepEqual(newFindings(c, baseConfig()), []);
  c.security.vsys1.push(secRule('Print-all', { id: 'x', from: ['Office-Trust'], to: ['Printers'], service: ['any'] }));
  const f = newFindings(c, baseConfig());
  assert.ok(f.length && f.every((x) => x.name === 'Print-all'));
  const good = baseConfig();
  SOLUTIONS['INC-3001'](good);
  assert.deepEqual(newFindings(good, baseConfig()), []);
});

test('suggested commands do what the ticket check does', () => {
  const cfg = baseConfig();
  const lab = baseLab();
  TICKETS.flatMap((t) => t.checks).filter((c) => c.flow).forEach(({ flow }) => {
    const host = lab.hosts.find((h) => h.id === flow.from);
    const r = exec(commandFor(flow), { cfg, lab, host });
    assert.ok(r.result, commandFor(flow));
    if (!/^nc/.test(commandFor(flow))) assert.equal(r.result.ok, simulate(cfg, lab, flow).ok, `${flow.from}: ${commandFor(flow)}`);
  });
});
