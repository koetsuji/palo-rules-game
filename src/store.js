// One small store for the admin lab. Candidate and running config are separate on purpose:
// nothing you edit touches traffic until you commit.
import { useSyncExternalStore } from 'preact/compat';
import { baseConfig, baseLab, AMBIENT } from './data/company.js';
import { TICKETS, runTicket } from './data/tickets.js';
import { simulate } from './engine/simulate.js';
import { clone, diff, validate } from './engine/config.js';

const KEY = 'palo.lab.v2';
const load = () => {
  try {
    const s = JSON.parse(localStorage.getItem(KEY));
    return s && s.candidate && s.running && s.lab ? s : null;
  } catch {
    return null;
  }
};
const fresh = () => ({ candidate: baseConfig(), running: baseConfig(), lab: baseLab(), solved: {}, hints: {}, audit: [], snapshots: [], seenIntro: false });

let state = {
  ...fresh(), ...load(),
  logs: [], threats: [], hits: {}, results: {}, undo: [], toasts: [], vsys: 'vsys1',
  ticket: null, panel: typeof innerWidth === 'number' && innerWidth > 1180, tester: null, trace: null, last: null, seat: '',
};
const subs = new Set();
const save = () => {
  try {
    const { candidate, running, lab, solved, hints, audit, snapshots, seenIntro } = state;
    localStorage.setItem(KEY, JSON.stringify({ candidate, running, lab, solved, hints, audit: audit.slice(0, 80), snapshots, seenIntro }));
  } catch { /* storage full or blocked: the lab still works for this visit */ }
};
export const set = (patch, persist) => {
  state = { ...state, ...(typeof patch === 'function' ? patch(state) : patch) };
  if (persist) save();
  subs.forEach((f) => f());
};
export const get = () => state;
export const useStore = (sel = (s) => s) => useSyncExternalStore((f) => (subs.add(f), () => subs.delete(f)), () => sel(state));

/* ---------- small helpers ---------- */

let tid = 0;
export const toast = (text) => {
  const id = ++tid;
  set((s) => ({ toasts: [...s.toasts, { id, text }] }));
  setTimeout(() => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })), 4200);
};
const note = (op, what) => ({ time: Date.now(), op, what });

export const changes = (s = state) => diff(s.running, s.candidate);

/* ---------- editing ---------- */

export function edit(what, fn) {
  const next = clone(state.candidate);
  fn(next);
  set((s) => ({ candidate: next, undo: [...s.undo.slice(-24), s.candidate], audit: [note('edit', what), ...s.audit] }), true);
}
export function editLab(what, fn) {
  const next = clone(state.lab);
  fn(next);
  set((s) => ({ lab: next, audit: [note('lab', what), ...s.audit] }), true);
}
export function undo() {
  if (!state.undo.length) return;
  set((s) => ({ candidate: s.undo[s.undo.length - 1], undo: s.undo.slice(0, -1), audit: [note('undo', 'Last change undone'), ...s.audit] }), true);
}
export function revert() {
  set((s) => ({ candidate: clone(s.running), undo: [...s.undo.slice(-24), s.candidate], audit: [note('revert', 'Candidate reset to the running config'), ...s.audit] }), true);
  toast('Candidate reset to the running config.');
}
export function commit() {
  const { errors } = validate(state.candidate);
  if (errors.length) return false;
  const count = changes().length;
  set((s) => ({ running: clone(s.candidate), audit: [note('commit', `Commit, ${count} change${count === 1 ? '' : 's'}`), ...s.audit] }), true);
  if (state.ticket) check(state.ticket);
  return true;
}
export function saveSnapshot(name) {
  set((s) => ({ snapshots: [{ name, time: Date.now(), config: clone(s.candidate) }, ...s.snapshots.filter((x) => x.name !== name)].slice(0, 10), audit: [note('save', `Snapshot ${name}`), ...s.audit] }), true);
}
export function loadConfig(config, what) {
  const base = baseConfig();
  set((s) => ({ candidate: { ...base, ...clone(config) }, undo: [...s.undo.slice(-24), s.candidate], audit: [note('load', what), ...s.audit] }), true);
}
export function resetLab() {
  set({ ...fresh(), seenIntro: true, logs: [], threats: [], hits: {}, results: {}, undo: [], ticket: null, trace: null, last: null }, true);
  ambient();
  toast('Lab reset to day one.');
}

/* ---------- traffic ---------- */

function record(results) {
  set((s) => {
    const hits = { ...s.hits };
    results.forEach((r) => r.sessions.forEach((x) => {
      if (x.ruleId) hits[`${x.vsys}/${x.ruleId}`] = { n: (hits[`${x.vsys}/${x.ruleId}`]?.n || 0) + 1, last: Date.now() };
    }));
    return {
      hits,
      logs: [...results.flatMap((r) => r.logs).reverse(), ...s.logs].slice(0, 500),
      threats: [...results.flatMap((r) => r.threats).reverse(), ...s.threats].slice(0, 200),
    };
  });
}

export function run(flow, { candidate = false } = {}) {
  const r = simulate(candidate ? state.candidate : state.running, state.lab, flow);
  if (!candidate) record([r]);
  set({ last: { ...r, candidate } });
  return r;
}

export function ambient() {
  const now = Date.now();
  record(AMBIENT.filter((f) => state.lab.hosts.some((h) => h.id === f.from)).map((f, i) => simulate(state.running, state.lab, f, { now: new Date(now - (AMBIENT.length - i) * 37000) })));
}

export function check(id) {
  const t = TICKETS.find((x) => x.id === id);
  const flows = [];
  const res = runTicket(t, (c, l, f) => {
    const r = simulate(c, l, f);
    flows.push(r);
    return r;
  }, state.running, state.lab);
  record(flows);
  const first = res.ok && !state.solved[id];
  set((s) => ({ results: { ...s.results, [id]: res }, solved: res.ok ? { ...s.solved, [id]: s.solved[id] || Date.now() } : s.solved }), true);
  if (first) toast(`${id} closed. ${t.title}.`);
  return res;
}
export const hint = (id) => set((s) => ({ hints: { ...s.hints, [id]: (s.hints[id] || 0) + 1 } }), true);

ambient();
