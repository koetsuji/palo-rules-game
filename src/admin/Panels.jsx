import { useEffect, useRef, useState } from 'preact/hooks';
import { X, Play, Check, ChevronLeft, CircleDashed, Lightbulb, RotateCw, ArrowLeftRight } from 'lucide-react';
import { Button, Dialog, Field, Input, Segmented, Select, cx } from '../ui/kit.jsx';
import { HostIcon, Trace } from '../ui/Trace.jsx';
import { TICKETS, LEVELS } from '../data/tickets.js';
import { PAYLOADS } from '../engine/apps.js';
import { allApps } from '../engine/resolve.js';
import { validate } from '../engine/config.js';
import { changes, check, commit, hint, run, set, toast, useStore } from '../store.js';

/* ---------- traffic test ---------- */

export function Tester({ initial = {} }) {
  const lab = useStore((s) => s.lab);
  const running = useStore((s) => s.running);
  const candidate = useStore((s) => s.candidate);
  const dirty = running !== candidate && changes().length > 0;
  const [f, setF] = useState({ from: 'pc-finance01', to: 'saas.example.com', custom: '', app: 'ssl', port: '', payload: 'none', ...initial, cfg: initial.cfg || 'running' });
  const [r, setR] = useState(null);
  const up = (p) => setF((x) => ({ ...x, ...p }));
  useEffect(() => { up(initial); setR(null); }, [initial.from, initial.to, initial.cfg]);
  const apps = allApps(candidate, 'shared');
  const port = apps.find((a) => a.name === f.app)?.ports[0] || 'tcp/0';
  const hosts = (l) => l.map((h) => ({ value: h.id, label: `${h.name} (${h.ip})` }));
  const inside = lab.hosts.filter((h) => !h.internet);
  const outside = lab.hosts.filter((h) => h.internet);
  const go = (e) => {
    e?.preventDefault();
    const to = f.to === 'custom' ? f.custom.trim() : f.to;
    setR(run({ from: f.from, to, app: f.app, port: f.port, payload: f.payload }, { candidate: f.cfg === 'candidate' }));
  };
  const swap = () => f.to !== 'custom' && up({ from: f.to, to: f.from });
  return (
    <div class="tester">
      <form class="form" onSubmit={go}>
        <Field label="From"><Select value={f.from} onChange={(from) => up({ from })} options={[{ group: 'Inside', items: hosts(inside) }, { group: 'Internet', items: hosts(outside) }]} /></Field>
        <Field label="To"><Select value={f.to} onChange={(to) => up({ to })} options={[{ group: 'Inside', items: hosts(inside) }, { group: 'Internet', items: hosts(outside) }, { group: 'Other', items: [{ value: 'custom', label: 'An address or name I type' }] }]} /></Field>
        {f.to === 'custom' && <Field label="Address or name" full hint="For example 203.0.113.10, 10.10.10.1 or www.northpier.example"><Input value={f.custom} onChange={(custom) => up({ custom })} /></Field>}
        <Field label="Application"><Select value={f.app} onChange={(app) => up({ app, port: '' })} options={apps.map((a) => a.name)} /></Field>
        <Field label="Port"><Input type="number" min="1" max="65535" placeholder={port} value={f.port} onChange={(p) => up({ port: p })} disabled={f.app === 'ping'} /></Field>
        <Field label="Content"><Select value={f.payload} onChange={(payload) => up({ payload })} options={PAYLOADS.map((p) => ({ value: p.id, label: p.label }))} /></Field>
        <div class="field"><span class="lab">Against</span><div><Segmented label="Configuration to test" value={f.cfg} onChange={(cfg) => up({ cfg })} options={[{ value: 'running', label: 'Running' }, { value: 'candidate', label: 'Candidate' }]} /></div></div>
        <div class="full tester-go">
          <Button kind="primary" icon={Play} type="submit" onClick={go}>Send traffic</Button>
          <Button kind="ghost" icon={ArrowLeftRight} onClick={swap} disabled={f.to === 'custom'}>Swap ends</Button>
        </div>
        {f.cfg === 'running' && dirty && <p class="full note c-amber">You have changes that are not committed. This test ignores them.</p>}
      </form>
      {r && <Trace key={r.logs[0]?.id || Math.random()} r={r} cfg={f.cfg === 'candidate' ? candidate : running} />}
    </div>
  );
}

export function Sheet({ title, onClose, children, wide }) {
  const ref = useRef();
  useEffect(() => {
    const k = (e) => e.key === 'Escape' && !document.querySelector('dialog[open]') && onClose();
    addEventListener('keydown', k);
    ref.current?.focus();
    return () => removeEventListener('keydown', k);
  }, []);
  return (
    <aside class={cx('sheet', wide && 'wide')} aria-label={title} tabIndex={-1} ref={ref}>
      <header><h2>{title}</h2><Button kind="ghost" icon={X} aria-label="Close" onClick={onClose} /></header>
      <div class="sheet-body">{children}</div>
    </aside>
  );
}

/* ---------- tickets ---------- */

export function Tickets({ onTrace }) {
  const open = useStore((s) => s.ticket);
  const solved = useStore((s) => s.solved);
  const t = TICKETS.find((x) => x.id === open);
  if (t) return <Ticket t={t} onTrace={onTrace} />;
  const next = TICKETS.find((x) => !solved[x.id]);
  const done = Object.keys(solved).length;
  return (
    <div class="tk-list">
      <div class="tk-progress"><span>{done} of {TICKETS.length} closed</span><div class="meter"><i style={`width:${(done / TICKETS.length) * 100}%`} /></div></div>
      {done === TICKETS.length && <p class="note c-green">Every ticket is closed. The lab is yours: add a VLAN, break a route, publish a server.</p>}
      {LEVELS.map((l, n) => (
        <section key={l}>
          <h3>{l}</h3>
          <ul>
            {TICKETS.filter((x) => x.level === n).map((x) => (
              <li key={x.id}>
                <button type="button" class={cx('tk', solved[x.id] && 'done', next?.id === x.id && 'next')} onClick={() => set({ ticket: x.id })}>
                  {solved[x.id] ? <Check size={16} className="g" /> : <CircleDashed size={16} />}
                  <span><b>{x.title}</b><span class="muted">{x.id}, {x.where}</span></span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function Ticket({ t, onTrace }) {
  const res = useStore((s) => s.results[t.id]);
  const shown = useStore((s) => s.hints[t.id] || 0);
  const solved = useStore((s) => !!s.solved[t.id]);
  const running = useStore((s) => s.running);
  const candidate = useStore((s) => s.candidate);
  const n = running === candidate ? 0 : changes().length;
  const idx = TICKETS.indexOf(t);
  const next = TICKETS[idx + 1];
  return (
    <article class="tk-one">
      <button type="button" class="back" onClick={() => set({ ticket: null })}><ChevronLeft size={16} />All tickets</button>
      <h3>{t.title}</h3>
      <p class="muted">{t.id} from {t.from}. Look in {t.where}.</p>
      {t.after && <p class="muted">Easier after {t.after}.</p>}
      <p class="tk-body">{t.body}</p>
      <h4>It is closed when</h4>
      <ul class="checks-list">
        {(res?.results || t.checks).map((c, i) => (
          <li key={i} class={res ? (c.ok ? 'ok' : 'no') : ''}>
            <span class="si">{res ? (c.ok ? <Check size={13} /> : <X size={13} />) : null}</span>
            <span>{c.label}{res && !c.ok && c.result && <small>{c.result.ok ? 'It passes, and it should not.' : c.result.summary}</small>}</span>
            {c.result && <button type="button" class="link" onClick={() => onTrace(c.result)}>Trace</button>}
          </li>
        ))}
      </ul>
      {n > 0 && <p class="note c-amber">{n} {n === 1 ? 'change is' : 'changes are'} not committed. Checks use the running config.</p>}
      <div class="tk-act">
        <Button kind="primary" icon={RotateCw} onClick={() => check(t.id)}>Run the checks</Button>
        {!solved && shown < t.hints.length && <Button icon={Lightbulb} onClick={() => hint(t.id)}>{shown ? 'Next hint' : 'Give me a hint'}</Button>}
      </div>
      {shown > 0 && <ol class="hints">{t.hints.slice(0, shown).map((h, i) => <li key={i}>{h}</li>)}</ol>}
      {solved && <div class="note c-green"><b>Closed.</b> {t.lesson}</div>}
      {solved && next && <Button onClick={() => set({ ticket: next.id })}>Next: {next.title}</Button>}
    </article>
  );
}

/* ---------- commit ---------- */

export function CommitDialog({ onClose }) {
  const candidate = useStore((s) => s.candidate);
  const list = changes();
  const { errors, warnings } = validate(candidate);
  const [state, setState] = useState('ready');
  const go = () => {
    setState('busy');
    setTimeout(() => {
      commit();
      toast(`Commit complete. ${list.length} ${list.length === 1 ? 'change is' : 'changes are'} now running.`);
      onClose();
    }, 700);
  };
  const verb = { add: 'Added', edit: 'Changed', delete: 'Deleted', move: 'Moved' };
  return (
    <Dialog title="Commit" onClose={onClose} footer={<>
      <span class="grow muted">{errors.length ? `${errors.length} ${errors.length === 1 ? 'error blocks' : 'errors block'} this commit` : ''}</span>
      <Button kind="primary" disabled={!!errors.length || !list.length || state === 'busy'} onClick={go}>{state === 'busy' ? 'Committing' : 'Commit'}</Button>
      <Button onClick={onClose}>Cancel</Button>
    </>}>
      <div class="commit">
        <p class="muted">Traffic follows the running config. Committing replaces it with what you edited.</p>
        {errors.length > 0 && <Issues title="Errors" tone="red" items={errors} />}
        {warnings.length > 0 && <Issues title="Warnings" tone="amber" items={warnings} />}
        <h3>{list.length ? `${list.length} ${list.length === 1 ? 'change' : 'changes'}` : 'No changes to commit'}</h3>
        <ul class="diff">
          {list.map((d, i) => (
            <li key={i} class={d.op}>
              <span class="op">{verb[d.op]}</span>
              <div>
                <span>{d.label} <b>{d.name}</b>{d.scope && <span class="muted"> in {d.scope}</span>}</span>
                {d.fields?.map((x) => <span key={x.k} class="chg"><span class="muted">{x.k}</span> <del>{x.from}</del> <ins>{x.to}</ins></span>)}
              </div>
            </li>
          ))}
        </ul>
      </div>
    </Dialog>
  );
}

const Issues = ({ title, tone, items }) => (
  <div class={`issues note c-${tone}`}><b>{title}</b><ul>{items.map((x, i) => <li key={i}><span>{x.where}</span> {x.text}</li>)}</ul></div>
);

export const HostName = ({ host }) => <span class="hn"><HostIcon host={host} size={14} />{host?.name}</span>;
