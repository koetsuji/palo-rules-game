import test from 'node:test';
import assert from 'node:assert/strict';
import { baseConfig, baseLab } from '../src/data/company.js';
import { TICKETS, runTicket } from '../src/data/tickets.js';
import { simulate } from '../src/engine/simulate.js';
import { validate, diff, clone } from '../src/engine/config.js';
import { SOLUTIONS } from './solutions.js';

const explain = (r) => r.results.filter((x) => !x.ok).map((x) => `${x.label}: ${x.result ? `${x.result.status}, ${x.result.summary}` : 'config'}`).join('\n');

test('base config commits without errors', () => {
  assert.deepEqual(validate(baseConfig()).errors, []);
});

for (const t of TICKETS) {
  test(`${t.id} is open at the start and closes with a correct config`, () => {
    const cfg = baseConfig();
    const lab = baseLab();
    assert.equal(runTicket(t, simulate, cfg, lab).ok, false, 'already solved');
    SOLUTIONS[t.id](cfg, lab);
    const r = runTicket(t, simulate, cfg, lab);
    assert.ok(r.ok, explain(r));
    assert.deepEqual(validate(cfg).errors, []);
    assert.ok(t.id === 'INC-3013' || diff(baseConfig(), cfg).length > 0);
  });
}

test('all tickets can be closed on the same firewall', () => {
  const cfg = baseConfig();
  const lab = baseLab();
  TICKETS.forEach((t) => SOLUTIONS[t.id](cfg, lab));
  TICKETS.forEach((t) => {
    const r = runTicket(t, simulate, cfg, lab);
    assert.ok(r.ok, `${t.id}\n${explain(r)}`);
  });
  assert.deepEqual(validate(cfg).errors, []);
});

test('opening everything closes no ticket', () => {
  const cfg = clone(baseConfig());
  const open = cfg.security.vsys1.find((r) => r.name === 'TEMP-guest-fix');
  ['vsys1', 'vsys2', 'vsys3'].forEach((v) => cfg.security[v].unshift({ ...open, id: `any-${v}`, name: 'ANY', from: ['any'] }));
  const closed = TICKETS.filter((t) => runTicket(t, simulate, cfg, baseLab()).ok).map((t) => t.id);
  assert.deepEqual(closed, []);
});
