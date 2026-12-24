import test from 'node:test';
import assert from 'node:assert/strict';
import { LESSONS, FREE, compile, labFor, startState, story } from '../src/data/beginner.js';
import { simulate } from '../src/engine/simulate.js';

const r = (action, app, from, to) => ({ id: `${action}${app}${from}${to}`, action, app, from, to });
const SOLVE = {
  closed: (s) => s.rules.fw.push(r('allow', 'web', 'Office', 'Internet')),
  answers: (s) => s.rules.fw.pop(),
  narrow: (s) => Object.assign(s.rules.fw[1], { app: 'web', to: 'Internet' }),
  order: (s) => s.rules.fw.splice(1, 0, s.rules.fw.pop()),
  snat: (s) => (s.nat.hide.Guests = true),
  dnat: (s) => { s.nat.publish = 'shop'; s.rules.fw.push(r('allow', 'web', 'Internet', 'Servers/shop')); },
  appid: (s) => (s.rules.fw[0].app = 'web'),
  two: (s) => s.rules.dc.push(r('allow', 'db', 'Link', 'Data center/db')),
};
const play = (l, s) => l.tests.map((t) => {
  const w = l.world || 'one';
  const res = simulate(compile(w, s), labFor(w), t.flow);
  return { ok: res.ok === t.want, res, tale: story(res, s, w) };
});

for (const l of LESSONS) {
  test(`lesson ${l.id} starts open, can be solved, and always tells a story`, () => {
    const s = startState(l);
    const before = play(l, s);
    assert.ok(before.some((x) => !x.ok), 'already solved');
    SOLVE[l.id](s);
    const after = play(l, s);
    after.forEach((x, i) => assert.ok(x.ok, `${l.tests[i].label}: ${x.res.summary}`));
    [...before, ...after].forEach((x) => {
      assert.ok(x.tale.length >= 2);
      x.tale.forEach((t) => assert.ok(!/undefined|null|NaN/.test(JSON.stringify([t.title, t.text, t.at, t.from])), JSON.stringify(t)));
      assert.equal(x.tale[x.tale.length - 1].ok, x.res.ok, `last step disagrees: ${x.tale[x.tale.length - 1].title}`);
    });
  });
}

test('free play tells a story for every pair of machines', () => {
  const s = startState(FREE);
  const lab = labFor('one');
  lab.hosts.forEach((a) => [...lab.hosts.map((h) => h.id), '203.0.113.10'].forEach((to) => ['ssl', 'ssh', 'ms-ds-smb'].forEach((app) => {
    if (a.id === to) return;
    const res = simulate(compile('one', s), lab, { from: a.id, to, app });
    const tale = story(res, s, 'one');
    assert.ok(tale.length, `${a.id} to ${to} ${app}`);
    assert.equal(tale[tale.length - 1].ok, res.ok, `${a.id} to ${to} ${app}: ${res.summary} / ${tale[tale.length - 1].title}`);
  })));
});

test('no long dashes in player facing text', async () => {
  const { readFileSync, readdirSync, statSync } = await import('node:fs');
  const walk = (d) => readdirSync(d).flatMap((f) => (statSync(`${d}/${f}`).isDirectory() ? (f === 'legacy' ? [] : walk(`${d}/${f}`)) : [`${d}/${f}`]));
  walk('src').forEach((f) => assert.ok(!/[\u2013\u2014]/.test(readFileSync(f, 'utf8')), f));
});
