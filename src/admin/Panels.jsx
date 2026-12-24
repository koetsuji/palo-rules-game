import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { X, Play, Check, ChevronLeft, CircleDashed, Lightbulb, RotateCw, ArrowLeftRight, Siren, Laptop, ArrowRight, Share2, CalendarDays } from 'lucide-react';
import { Button, Dialog, Field, Input, Segmented, Select, cx } from '../ui/kit.jsx';
import { HostIcon, Trace } from '../ui/Trace.jsx';
import { LANG, tr } from '../i18n.js';
import { TICKETS, LEVELS } from '../data/tickets.js';
import { PAYLOADS } from '../engine/apps.js';
import { allApps } from '../engine/resolve.js';
import { validate } from '../engine/config.js';
import { changes, check, checkIncident, clue, commit, endIncident, go, hint, onCall, peek, review, run, set, startIncident, toast, useStore } from '../store.js';

// The full explanation, behind one click while an incident is open.
export function Trip({ r, cfg }) {
  const quiet = useStore((s) => onCall(s));
  const [shown, setShown] = useState(false);
  if (!quiet || shown) return <Trace r={r} cfg={cfg} open={go} />;
  return (
    <div class="gate">
      <p class={cx('act', r.ok ? 'ok' : 'no')}>{r.ok ? tr`It works.` : tr`It fails.`}</p>
      <Button onClick={() => { setShown(true); peek(); }}>{tr`Show the whole trip`}</Button>
      <p class="muted">{tr`You are on an incident. The trip gives the answer away, so it counts as a peek.`}</p>
    </div>
  );
}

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
        <Field label="From"><Select value={f.from} onChange={(from) => up({ from })} options={[{ group: tr`Inside`, items: hosts(inside) }, { group: tr`Internet`, items: hosts(outside) }]} /></Field>
        <Field label="To"><Select value={f.to} onChange={(to) => up({ to })} options={[{ group: tr`Inside`, items: hosts(inside) }, { group: tr`Internet`, items: hosts(outside) }, { group: tr`Other`, items: [{ value: 'custom', label: tr`An address or name I type` }] }]} /></Field>
        {f.to === 'custom' && <Field label={tr`Address or name`} full hint={tr`For example 203.0.113.10, 10.10.10.1 or www.northpier.example`}><Input value={f.custom} onChange={(custom) => up({ custom })} /></Field>}
        <Field label="Application"><Select value={f.app} onChange={(app) => up({ app, port: '' })} options={apps.map((a) => a.name)} /></Field>
        <Field label="Port"><Input type="number" min="1" max="65535" placeholder={port} value={f.port} onChange={(p) => up({ port: p })} disabled={f.app === 'ping'} /></Field>
        <Field label="Content"><Select value={f.payload} onChange={(payload) => up({ payload })} options={PAYLOADS.map((p) => ({ value: p.id, label: p.label }))} /></Field>
        <div class="field"><span class="lab">{tr`Against`}</span><div><Segmented label={tr`Configuration to test`} value={f.cfg} onChange={(cfg) => up({ cfg })} options={[{ value: 'running', label: tr`Running` }, { value: 'candidate', label: tr`Candidate` }]} /></div></div>
        <div class="full tester-go">
          <Button kind="primary" icon={Play} type="submit" onClick={go}>{tr`Send traffic`}</Button>
          <Button kind="ghost" icon={ArrowLeftRight} onClick={swap} disabled={f.to === 'custom'}>{tr`Swap ends`}</Button>
        </div>
        {f.cfg === 'running' && dirty && <p class="full note c-amber">{tr`You have changes that are not committed. This test ignores them.`}</p>}
      </form>
      {r && <Trip key={r.flow.sport || r.logs[0]?.id || Math.random()} r={r} cfg={f.cfg === 'candidate' ? candidate : running} />}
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
  const incident = useStore((s) => s.incident);
  if (incident) return <Incident onTrace={onTrace} />;
  if (t) return <Ticket t={t} onTrace={onTrace} />;
  const next = TICKETS.find((x) => !solved[x.id]);
  const done = Object.keys(solved).length;
  return (
    <div class="tk-list">
      <div class="tk-progress"><span>{done}{tr` of `}{TICKETS.length}{tr` closed`}</span><div class="meter"><i style={`width:${(done / TICKETS.length) * 100}%`} /></div></div>
      {done === TICKETS.length && <p class="note c-green">{tr`Every ticket is closed. Now go on call.`}</p>}
      <OnCall />
      {LEVELS.map((l, n) => (
        <section key={l}>
          <h3>{l}</h3>
          <ul>
            {TICKETS.filter((x) => x.level === n).map((x) => (
              <li key={x.id}>
                <button type="button" class={cx('tk', solved[x.id] && tr`done`, next?.id === x.id && 'next')} onClick={() => set({ ticket: x.id })}>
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
      <button type="button" class="back" onClick={() => set({ ticket: null })}><ChevronLeft size={16} />{tr`All tickets`}</button>
      <h3>{t.title}</h3>
      <p class="muted">{t.id}{tr`, opened by `}{t.from}.</p>
      {t.after && <p class="muted">{tr`Easier after `}{t.after}.</p>}
      <p class="tk-body">{t.body}</p>
      <div class="tk-act">
        <Button size="sm" icon={Laptop} onClick={() => set({ tester: { from: t.checks[0].flow.from } })}>{tr`Sit at `}{t.checks[0].flow.from}</Button>
        {[...new Set(t.where.match(/vsys\d/g) || [])].map((v) => <Button size="sm" key={v} icon={ArrowRight} onClick={() => go({ page: 'security', vsys: v })}>{tr`Rules in ${v}`}</Button>)}
      </div>
      <h4>{tr`It is closed when`}</h4>
      <Checks list={res?.results || t.checks} ran={!!res} onTrace={onTrace} />
      <Pending n={n} />
      <div class="tk-act">
        <Button kind="primary" icon={RotateCw} onClick={() => check(t.id)}>{tr`Run the checks`}</Button>
        {!solved && shown < t.hints.length && <Button icon={Lightbulb} onClick={() => hint(t.id)}>{shown ? tr`Next hint` : tr`Give me a hint`}</Button>}
      </div>
      {shown > 0 && <ol class="hints">{t.hints.slice(0, shown).map((h, i) => <li key={i}>{h}</li>)}</ol>}
      {solved && <div class="note c-green"><b>{tr`Closed.`}</b> {t.lesson}</div>}
      {solved && <Review id={t.id} />}
      {solved && next && <Button onClick={() => set({ ticket: next.id })}>{tr`Next: `}{next.title}</Button>}
    </article>
  );
}

const Checks = ({ list, ran, onTrace, quiet }) => (
  <ul class="checks-list">
    {list.map((c, i) => (
      <li key={i} class={ran ? (c.ok ? 'ok' : 'no') : ''}>
        <span class="si">{ran ? (c.ok ? <Check size={13} /> : <X size={13} />) : null}</span>
        <span>{c.label}{ran && !c.ok && (c.note || (c.result && !quiet)) && <small>{c.note || (c.result.ok ? tr`It passes, and it should not.` : c.result.summary)}</small>}</span>
        {c.result && !quiet && <button type="button" class="link" onClick={() => onTrace(c.result)}>{tr`Trace`}</button>}
      </li>
    ))}
  </ul>
);
const Pending = ({ n }) => n > 0 && <p class="note c-amber">{n === 1 ? tr`One change is not committed.` : tr`${n} changes are not committed.`}{tr` Checks use the running config.`}</p>;

/* It works. Would an auditor sign it? */
function Review({ id }) {
  const running = useStore((s) => s.running);
  const reviews = useStore((s) => s.reviews);
  const list = useMemo(() => review(id), [running, reviews, id]);
  if (!reviews[id]) return null;
  if (!list.length) return <p class="note c-blue"><b>{tr`Clean.`}</b>{tr` The best practice check has nothing to say about your changes.`}</p>;
  return (
    <div class="note c-amber review">
      <b>{tr`It works, and an auditor would still circle this:`}</b>
      <ul>{list.slice(0, 4).map((f) => <li key={f.key}><button type="button" class="link" onClick={() => go(f)}>{f.name}</button>{f.vsys && <span class="muted">{tr` in `}{f.vsys}</span>}<span>{f.title}. {f.why}</span></li>)}</ul>
      {list.length > 4 && <button type="button" class="link" onClick={() => go({ page: 'practice' })}>{tr`${list.length - 4} more in Best Practice Check`}</button>}
    </div>
  );
}

/* ---------- on call: something breaks, somebody complains ---------- */

const score = ({ clues, peeks = 0 }) => {
  const l = [clues && (clues === 1 ? tr`1 clue` : tr`${clues} clues`), peeks && (peeks === 1 ? tr`1 peek` : tr`${peeks} peeks`)].filter(Boolean);
  return l.length ? tr`, with ${l.join(tr` and `)}` : tr`, with no help at all`;
};
const time = (s) => (s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`);

/* ---------- the same incident for everybody ---------- */

const two = (n) => String(n).padStart(2, '0');
const today = (d = new Date()) => `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
const isDay = (code) => /^\d{4}-\d\d-\d\d$/.test(code);
const dayName = (code) => new Date(`${code}T12:00`).toLocaleDateString(LANG === 'fr' ? 'fr-FR' : 'en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
const linkTo = (code) => `${location.origin}${location.pathname}#/admin/incident/${code}`;
const copy = async (text, done) => {
  try {
    if (matchMedia('(pointer: coarse)').matches && navigator.share) return await navigator.share({ text });
    await navigator.clipboard.writeText(text);
    return toast(done);
  } catch {
    return undefined; // closed the share sheet, or the browser refused
  }
};

export function Challenge({ code }) {
  const inc = useStore((s) => s.incident);
  const took = useStore((s) => s.daily[code]);
  const close = () => set({ challenge: null });
  const busy = inc && !inc.closed;
  const start = () => {
    if (inc) endIncident(busy || !!inc.code);
    startIncident(code);
  };
  return (
    <Dialog title={isDay(code) ? tr`Incident of ${dayName(code)}` : tr`Incident ${code}`} onClose={close} footer={<><Button icon={Share2} onClick={() => copy(linkTo(code), tr`Link copied.`)}>{tr`Copy the link`}</Button><Button kind="primary" icon={Siren} onClick={busy && inc.code === code ? close : start}>{busy && inc.code === code ? tr`Go on` : tr`Start the clock`}</Button></>}>
      <div class="intro">
        <p>{tr`Everyone who opens this link gets the same broken firewall. Find what is wrong, fix it, commit, and compare your time.`}</p>
        <p class="muted">{tr`It runs on a factory copy. Your own firewall and your tickets wait on the side and come back afterwards.`}</p>
        {took && <p>{tr`You fixed this one in ${time(took)}. Only the first time counts.`}</p>}
        {busy && inc.code !== code && <p class="act warn">{tr`You are in the middle of another incident. Starting this one gives it up.`}</p>}
      </div>
    </Dialog>
  );
}

function ShareResult({ inc }) {
  const text = tr`Palo Rules, ${isDay(inc.code) ? tr`incident of ${dayName(inc.code)}` : tr`incident ${inc.code}`}: fixed in ${time(inc.took)}${score(inc)}. Your turn: ${linkTo(inc.code)}`;
  return <div class="tk-act"><Button kind="primary" icon={Share2} onClick={() => copy(text, tr`Result copied, paste it anywhere.`)}>{tr`Share my result`}</Button></div>;
}

function OnCall() {
  const shift = useStore((s) => s.shift);
  const daily = useStore((s) => s.daily);
  const running = useStore((s) => s.running);
  const candidate = useStore((s) => s.candidate);
  const dirty = running !== candidate && changes().length > 0;
  return (
    <section class="oncall">
      <h3>{tr`On call`}</h3>
      <p>{tr`One random thing breaks on your firewall or on a server, and someone complains. You find it and fix it. Different every time.`}</p>
      <div class="tk-act"><Button icon={Siren} disabled={dirty} onClick={() => startIncident()}>{tr`Start an incident`}</Button><Button icon={CalendarDays} onClick={() => set({ challenge: today() })}>{tr`Incident of the day`}{daily[today()] && <Check size={14} aria-label={tr`done`} />}</Button></div>
      {dirty && <p class="muted">{tr`Commit or revert your changes first.`}</p>}
      {shift.closed > 0 && <p class="muted">{tr`${shift.closed} closed so far, fastest in ${time(shift.best)}.`}</p>}
    </section>
  );
}

function Incident({ onTrace }) {
  const inc = useStore((s) => s.incident);
  const res = useStore((s) => s.incidentResult);
  const running = useStore((s) => s.running);
  const candidate = useStore((s) => s.candidate);
  const [sure, setSure] = useState(false);
  const n = running === candidate ? 0 : changes().length;
  const clues = [
    tr`Repeat it from ${inc.flow.from}, then read the traffic log. Is it blocked, allowed with no reply, or missing from the log? Each one points somewhere else.`,
    inc.others ? (inc.others === 1 ? tr`One other connection is down for the same reason. What do they share?` : tr`${inc.others} other connections are down for the same reason. What do they share?`) : tr`Nothing else is affected, so it is specific to this connection.`,
    tr`The fault is in: ${inc.area}.`,
    inc.cause,
  ];
  const todo = [{ label: tr`${inc.flow.from} reaches ${inc.flow.to} (${inc.flow.app})` }, { label: tr`Everything that worked before the incident works again` }, { label: tr`Your fix did not open anything new` }];
  return (
    <article class="tk-one">
      <h3>{inc.closed ? tr`Incident closed` : tr`Something broke`}</h3>
      <p class="tk-body">{inc.text}</p>
      {!inc.closed && <div class="tk-act"><Button size="sm" icon={Laptop} onClick={() => set({ tester: { from: inc.flow.from } })}>{tr`Sit at `}{inc.flow.from}</Button><Button size="sm" icon={ArrowRight} onClick={() => (location.hash = '#/admin/monitor/traffic')}>{tr`Traffic log`}</Button></div>}
      <h4>{tr`It is closed when`}</h4>
      <Checks list={res?.results || todo} ran={!!res} onTrace={onTrace} quiet={!inc.closed} />
      <Pending n={n} />
      {!inc.closed && (
        <div class="tk-act">
          <Button kind="primary" icon={RotateCw} onClick={checkIncident}>{tr`Run the checks`}</Button>
          {inc.clues < clues.length && <Button icon={Lightbulb} onClick={clue}>{inc.clues === clues.length - 1 ? tr`Tell me what it is` : inc.clues ? tr`Next clue` : tr`Give me a clue`}</Button>}
        </div>
      )}
      {inc.clues > 0 && !inc.closed && <ol class="hints">{clues.slice(0, inc.clues).map((c, i) => <li key={i}>{c}</li>)}</ol>}
      {inc.closed && <div class="note c-green"><b>{tr`Fixed in ${time(inc.took)}${score(inc)}.`}</b> {inc.cause}</div>}
      {inc.closed && inc.code && <ShareResult inc={inc} />}
      {inc.closed
        ? <div class="tk-act"><Button icon={Siren} disabled={n > 0 && !inc.code} onClick={() => { endIncident(false); startIncident(); }}>{tr`Another one`}</Button><Button onClick={() => endIncident(false)}>{inc.code ? tr`Back to my own firewall` : tr`Back to the tickets`}</Button></div>
        : <div class="giveup">{sure ? <Button size="sm" kind="danger" onClick={() => endIncident(true)}>{inc.code ? tr`Yes, back to my own firewall` : tr`Yes, restore the firewall from before`}</Button> : <button type="button" class="link" onClick={() => setSure(true)}>{tr`Give up`}</button>}</div>}
    </article>
  );
}

/* ---------- commit ---------- */

const LABEL = { from: 'Source zone', to: 'Destination zone', src: 'Source address', dst: 'Destination address', negSrc: 'Negate source', negDst: 'Negate destination', app: 'Application', service: 'Service', user: 'Source user', url: 'URL category', action: 'Action', profile: 'Security profiles', logEnd: 'Log at session end', logStart: 'Log at session start', disabled: 'Disabled', desc: 'Description', tags: 'Tags', schedule: 'Schedule', type: 'Type', sType: 'Source translation', sAddr: 'Translated source', sIf: 'Translation interface', sAddrType: 'Source address type', dType: 'Destination translation', dAddr: 'Translated destination', dPort: 'Translated port', biDir: 'Bi-directional', toIf: 'Destination interface', ip: 'IP address', tag: 'VLAN tag', zone: 'Security zone', vr: 'Virtual router', mgmt: 'Management profile', up: 'Link up', value: 'Address', members: 'Members', entries: 'Entries', routes: 'Static routes', name: 'Name', userId: 'User-ID', color: 'Colour', filter: 'Match', port: 'Port', proto: 'Protocol', permitted: 'Permitted addresses' };
const say = (v) => ({ true: 'yes', false: 'no', dipp: 'dynamic IP and port' }[v] || v);

export function CommitDialog({ onClose }) {
  const candidate = useStore((s) => s.candidate);
  const list = changes();
  const { errors, warnings } = validate(candidate);
  const [state, setState] = useState('ready');
  const go = () => {
    setState('busy');
    setTimeout(() => {
      commit();
      toast(list.length === 1 ? tr`Commit complete. One change is now running.` : tr`Commit complete. ${list.length} changes are now running.`);
      onClose();
    }, 700);
  };
  const verb = { add: tr`Added`, edit: tr`Changed`, delete: tr`Deleted`, move: tr`Moved` };
  return (
    <Dialog title="Commit" onClose={onClose} footer={<>
      <span class="grow muted">{errors.length ? (errors.length === 1 ? tr`One error blocks this commit` : tr`${errors.length} errors block this commit`) : ''}</span>
      <Button kind="primary" disabled={!!errors.length || !list.length || state === 'busy'} onClick={go}>{state === 'busy' ? tr`Committing` : 'Commit'}</Button>
      <Button onClick={onClose}>Cancel</Button>
    </>}>
      <div class="commit">
        <p class="muted">{tr`Traffic follows the running config. Committing replaces it with what you edited.`}</p>
        {errors.length > 0 && <Issues title={tr`Errors`} tone="red" items={errors} />}
        {warnings.length > 0 && <Issues title={tr`Warnings`} tone="amber" items={warnings} />}
        <h3>{list.length ? (list.length === 1 ? tr`1 change` : tr`${list.length} changes`) : tr`No changes to commit`}</h3>
        <ul class="diff">
          {list.map((d, i) => (
            <li key={i} class={d.op}>
              <span class="op">{verb[d.op]}</span>
              <div>
                <span>{d.label} <b>{d.name}</b>{d.scope && <span class="muted">{tr` in `}{d.scope}</span>}</span>
                {d.fields?.map((x) => <span key={x.k} class="chg"><span class="muted">{LABEL[x.k] || x.k}</span> <del>{say(x.from)}</del> <ins>{say(x.to)}</ins></span>)}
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
