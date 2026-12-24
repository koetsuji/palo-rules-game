import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from '@babel/parser';
import fr from '../src/i18n/fr.js';

const files = (d) => readdirSync(d, { withFileTypes: true }).flatMap((f) => (f.isDirectory() ? (f.name === 'legacy' ? [] : files(join(d, f.name))) : /\.jsx?$/.test(f.name) ? [join(d, f.name)] : []));
const used = new Map();
const walk = (n, file) => {
  if (!n || typeof n !== 'object') return;
  if (Array.isArray(n)) return void n.forEach((x) => walk(x, file));
  if (n.type === 'TaggedTemplateExpression' && n.tag.name === 'tr') {
    const q = n.quasi;
    used.set(q.quasis.map((s, i) => s.value.cooked + (i < q.expressions.length ? `{${i}}` : '')).join(''), `${file}:${n.loc.start.line}`);
  }
  Object.keys(n).forEach((k) => k !== 'loc' && walk(n[k], file));
};
files('src').forEach((f) => walk(parse(readFileSync(f, 'utf8'), { sourceType: 'module', plugins: ['jsx'] }).program, f));

test('every text has its French version, and no French text is left over', () => {
  assert.ok(used.size > 1000);
  assert.deepEqual([...used].filter(([k]) => !(k in fr)).map(([k, at]) => `${at} ${k}`), []);
  assert.deepEqual(Object.keys(fr).filter((k) => !used.has(k)), []);
});

test('same parts to fill in, same spaces around, no long dashes', () => {
  const parts = (s) => [...s.matchAll(/\{\d+\}/g)].map((m) => m[0]).sort().join();
  Object.entries(fr).forEach(([en, f]) => {
    assert.equal(parts(f), parts(en), en);
    assert.equal(f.match(/^\s*/)[0] + f.match(/\s*$/)[0], en.match(/^\s*/)[0] + en.match(/\s*$/)[0], en);
    assert.doesNotMatch(f, /[—–]/, en);
  });
});
