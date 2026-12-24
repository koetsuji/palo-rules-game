import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ArrowDown, ArrowUp, Check, ChevronLeft, ChevronRight, Lock, Mail, Pause, Play, Plus, RotateCcw, Trash2, X, DoorOpen, Signpost, ListChecks, Stamp } from 'lucide-react';
import { Button, CheckBox, Logo, Select, ThemeButton, Zone, cx } from '../ui/kit.jsx';
import { HostIcon } from '../ui/Trace.jsx';
import { APPS, FREE, LESSONS, PUBLIC, WORLDS, compile, labFor, startState, story } from '../data/beginner.js';
import { simulate } from '../engine/simulate.js';
import '../styles/beginner.css';

const KEY = 'palo.beginner.v2';
const load = () => {
  try {
    return JSON.parse(localStorage.getItem(KEY)) || {};
  } catch {
    return {};
  }
};
const ALL = [...LESSONS, FREE];
let rid = 0;

export default function Beginner({ path }) {
  const [done, setDone] = useState(() => load().done || {});
  const start = ALL.findIndex((l) => l.id === path[0]);
  const [first] = useState(() => Math.max(0, LESSONS.findIndex((l) => !done[l.id]))); // fixed on arrival
  const at = start >= 0 ? start : first;
  const lesson = ALL[at];
  useEffect(() => { document.title = `${lesson.title}, Palo Rules`; scrollTo(0, 0); }, [lesson.id]);
  const finish = (id) => setDone((d) => {
    const n = { ...d, [id]: true };
    try {
      localStorage.setItem(KEY, JSON.stringify({ done: n }));
    } catch { /* progress stays for this visit */ }
    return n;
  });
  return (
    <div class="bg">
      <header class="bg-top">
        <a class="brand" href="#/" aria-label="Palo Rules, back to the start"><Logo /><span>Palo Rules</span></a>
        <nav aria-label="Lessons">
          {LESSONS.map((l, i) => (
            <a key={l.id} href={`#/beginner/${l.id}`} class={cx(done[l.id] && 'done')} aria-current={l.id === lesson.id ? 'step' : undefined} title={l.title} aria-label={`Lesson ${i + 1}, ${l.title}${done[l.id] ? ', done' : ''}`}>{done[l.id] && l.id !== lesson.id ? <Check size={14} /> : i + 1}</a>
          ))}
          <a href="#/beginner/free" class="free" aria-current={lesson.free ? 'step' : undefined}>Free play</a>
        </nav>
        <div class="bg-act"><a class="btn ghost hide-m" href="#/admin/dashboard">Network admin level</a><ThemeButton /></div>
      </header>
      <Lesson key={lesson.id} lesson={lesson} index={at} onDone={() => finish(lesson.id)} />
    </div>
  );
}

function Lesson({ lesson, index, onDone }) {
  const world = lesson.world || 'one';
  const W = WORLDS[world];
  const [state, setState] = useState(() => startState(lesson));
  const [results, setResults] = useState({});
  const [guesses, setGuesses] = useState({});
  const [trip, setTrip] = useState(null); // { test, res, steps }
  const [i, setI] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [free, setFree] = useState({ from: 'lena', to: 'news', app: 'ssl' });
  const cfg = useMemo(() => compile(world, state), [state, world]);
  const change = (fn) => {
    setState((s) => {
      const n = JSON.parse(JSON.stringify(s));
      fn(n);
      return n;
    });
    setResults({});
    setTrip(null);
    setPlaying(false);
  };
  const stageRef = useRef();

  const send = (k, t, guess) => {
    const res = simulate(cfg, labFor(world), t.flow);
    setTrip({ k, t, guess, res, steps: story(res, state, world) });
    setI(0);
    setPlaying(true);
    if (innerWidth < 900) stageRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };
  const last = trip && i === trip.steps.length - 1;

  useEffect(() => {
    if (!playing || !trip) return;
    if (last) {
      setPlaying(false);
      return;
    }
    const step = trip.steps[i];
    const t = setTimeout(() => setI((n) => n + 1), step.read ? 2600 : 1700);
    return () => clearTimeout(t);
  }, [playing, i, trip]);

  useEffect(() => {
    if (last && !lesson.free) setResults((r) => ({ ...r, [trip.k]: trip.res.ok }));
  }, [last, trip]);

  const solved = !lesson.free && lesson.tests.every((t, k) => results[k] === t.want);
  useEffect(() => { if (solved) onDone(); }, [solved]);
  const cur = trip?.steps[i];
  const next = ALL[index + 1];
  const fits = trip && trip.res.ok === trip.t.want;

  return (
    <main class="bg-main">
      <section class="bg-left">
        <div class="box ticket">
          <h1>{lesson.title}</h1>
          <blockquote>{lesson.story}{lesson.who && <cite>{lesson.who}</cite>}</blockquote>
          {lesson.idea && <details open={typeof innerWidth === 'number' && innerWidth > 900}><summary>The idea</summary><p>{lesson.idea}</p></details>}
          {lesson.todo && <p class="todo">{lesson.todo}</p>}
        </div>

        {W.walls.map((w) => (
          <Rules key={w.id} wall={w} world={world} list={state.rules[w.id] || []} cur={cur?.wall === w.id ? cur : null} change={(fn) => change((s) => fn(s.rules[w.id] ??= []))} title={W.walls.length > 1 ? `Rules of the ${w.name.toLowerCase()}` : 'Rules, read from the top'} />
        ))}

        {lesson.nat && (
          <div class={cx('box desk', cur?.nat && 'lit')}>
            <h2>Address desk</h2>
            <p class="muted">Going out: replace the sender with the public address of the firewall for</p>
            <div class="desk-out">{Object.keys(state.nat.hide).map((z) => <CheckBox key={z} label={z} value={state.nat.hide[z]} onChange={(v) => change((s) => { s.nat.hide[z] = v; })} />)}</div>
            <label class="desk-in"><span class="muted">Coming in: forward {PUBLIC} to</span>
              <Select value={state.nat.publish} onChange={(v) => change((s) => { s.nat.publish = v; })} options={[{ value: '', label: 'nobody' }, { value: 'shop', label: 'Web shop' }, { value: 'files', label: 'File server' }]} /></label>
          </div>
        )}
        <button type="button" class="again" onClick={() => { setState(startState(lesson)); setResults({}); setTrip(null); setGuesses({}); }}><RotateCcw size={14} />Start this one over</button>
      </section>

      <section class="bg-right" ref={stageRef}>
        <div class="box tests">
          {lesson.free ? (
            <div class="free-row">
              <Select aria-label="Who" value={free.from} onChange={(from) => setFree({ ...free, from })} options={W.hosts.map((x) => ({ value: x.id, label: x.name }))} />
              <span>talks to</span>
              <Select aria-label="Whom" value={free.to} onChange={(to) => setFree({ ...free, to })} options={[...W.hosts.map((x) => ({ value: x.id, label: x.name })), { value: PUBLIC, label: `Public address ${PUBLIC}` }]} />
              <span>using</span>
              <Select aria-label="Using" value={free.app} onChange={(app) => setFree({ ...free, app })} options={[{ value: 'ssl', label: 'the web' }, { value: 'ms-ds-smb', label: 'file sharing' }, { value: 'ssh', label: 'remote control' }, { value: 'bittorrent', label: 'hidden file sharing app' }]} />
              <Button kind="primary" icon={Mail} disabled={free.from === free.to} onClick={() => send('free', { flow: { ...free, ...(free.app === 'bittorrent' ? { port: 443, proto: 'tcp' } : {}) }, want: null })}>Send</Button>
            </div>
          ) : lesson.tests.map((t, k) => (
            <TestRow key={k} t={t} result={results[k]} busy={trip?.k === k && !last} guess={guesses[k]} onSend={(g) => { if (g !== undefined) setGuesses({ ...guesses, [k]: g }); send(k, t, g); }} />
          ))}
        </div>

        <Map world={world} cur={cur} trip={trip} nat={state.nat} showNat={lesson.nat} />

        {trip ? (
          <div class="box player">
            <div class="player-bar">
              <Button icon={ChevronLeft} aria-label="Previous step" disabled={!i} onClick={() => { setPlaying(false); setI(i - 1); }} />
              <Button icon={playing ? Pause : Play} aria-label={playing ? 'Pause' : 'Play'} onClick={() => { if (last) setI(0); setPlaying(!playing); }} />
              <Button icon={ChevronRight} aria-label="Next step" disabled={last} onClick={() => { setPlaying(false); setI(i + 1); }} />
              <div class="pips">{trip.steps.map((s, n) => <button type="button" key={n} aria-label={`Step ${n + 1}`} class={cx(n === i && 'on', n < i && 'past', s.ok === false && n <= i && 'no')} onClick={() => { setPlaying(false); setI(n); }} />)}</div>
            </div>
            <div class="player-in">
            <div class={cx('now', cur.ok === false && 'no')} aria-live="polite">
              <h2>{cur.title}</h2>
              <p>{cur.text}</p>
              {cur.read?.length > 0 && <ol class="read">{cur.read.map((r, n) => <li key={r.id} class={r.hit ? 'hit' : ''}><b>{n + 1}. {r.text}</b><span>{r.hit ? r.why : `Skipped: ${r.why}.`}</span></li>)}</ol>}
            {last && (
              <div class={cx('end', trip.res.ok ? 'ok' : 'no')}>
                <span class="end-i">{trip.res.ok ? <Check size={16} /> : <X size={16} />}</span>
                <p><b>{trip.res.ok ? 'It got through.' : trip.res.status === 'reset' ? 'It arrived and was refused.' : 'It did not get through.'}</b>{!lesson.free && <> {trip.guess !== undefined && (trip.guess === trip.res.ok ? 'You guessed right. ' : 'Not what you guessed, step back to see why. ')}{fits ? 'This is what the ticket wants.' : trip.res.ok ? 'The ticket wants this stopped.' : 'The ticket wants this to work.'}</>}</p>
              </div>
            )}
            </div>
            <Screen res={trip.res} done={last} />
            </div>
          </div>
        ) : !solved && <div class="box player wait"><p class="muted">{lesson.free ? 'Pick two machines and press Send.' : 'Make a guess above and the packet leaves. You will see every question the firewall asks.'}</p></div>}

        {solved && (!trip || last) && (
          <div class="box win">
            <h2>Ticket closed</h2>
            <p>{lesson.takeaway}</p>
            <p class="muted">On a real firewall: {lesson.term}</p>
            <div class="win-act">
              {next && !next.free && <a class="btn primary" href={`#/beginner/${next.id}`}>Next: {next.title}</a>}
              {(!next || next.free) && <><a class="btn primary" href="#/admin/dashboard">Try the network admin level</a><a class="btn" href="#/beginner/free">Free play</a></>}
            </div>
          </div>
        )}
      </section>
    </main>
  );
}

/* what the person at the machine sees, while the firewall thinks and after */
function Screen({ res, done }) {
  const { flow, src, target, ok } = res;
  const to = target?.name || flow.to;
  const slow = res.status !== 'reset';
  const body = !done ? <div class="sc-wait"><i /><span>Connecting</span></div>
    : flow.app === 'ssl' ? (ok ? <div class="sc-page"><b>{to}</b><i /><i /><i class="s" /></div> : <div class="sc-fail"><b>This page cannot be reached</b><span>{slow ? 'It took too long to answer.' : 'It refused the connection.'}</span></div>)
    : flow.app === 'ms-ds-smb' ? (ok ? <ul class="sc-list"><li>Contracts</li><li>Budget.xlsx</li><li>Holiday plan.docx</li></ul> : <div class="sc-fail"><b>Cannot open the folder</b><span>{to} does not answer.</span></div>)
    : flow.app === 'postgres' ? (ok ? <ul class="sc-list"><li>Pallets <em>412</em></li><li>Boxes <em>9 860</em></li><li>Tape <em>77</em></li></ul> : <div class="sc-fail"><b>No data</b><span>The database does not answer.</span></div>)
    : flow.app === 'bittorrent' ? <div class={ok ? 'sc-page' : 'sc-fail'}><b>{ok ? 'Sharing 214 files' : 'No connection'}</b><span>{ok ? 'with a stranger' : 'The app found nobody.'}</span></div>
    : <pre class="sc-term">{ok ? `Connected to ${to}\n$ _` : `Connecting to ${to}\n${slow ? 'timed out' : 'refused'}`}</pre>;
  const app = { ssl: 'Browser', 'ms-ds-smb': 'Shared folder', postgres: 'Stock app', bittorrent: 'Sharing app' }[flow.app] || 'Remote control';
  return (
    <figure class={cx('screen', done && (ok ? 'ok' : 'no'))}>
      <figcaption>On {{ lena: "Lena's laptop", guest: "the visitor's phone", customer: "the customer's screen", stranger: "the stranger's screen" }[src.id] || `the ${src.name.toLowerCase()}`}</figcaption>
      <div class="sc"><span class="sc-bar">{app}</span>{body}</div>
    </figure>
  );
}

function TestRow({ t, result, busy, guess, onSend }) {
  const fits = result === t.want;
  return (
    <div class={cx('test', result !== undefined && (fits ? 'ok' : 'no'))}>
      <span class="ti">{result === undefined ? <Mail size={14} /> : fits ? <Check size={14} /> : <X size={14} />}</span>
      <div class="tl"><b>{t.label}</b><span class="muted">{t.want ? 'Should work' : 'Should be stopped'}</span></div>
      {guess === undefined ? (
        <div class="tg"><span class="muted">What happens now?</span><Button size="sm" onClick={() => onSend(true)}>It passes</Button><Button size="sm" onClick={() => onSend(false)}>It stops</Button></div>
      ) : <Button size="sm" kind={result === undefined ? 'primary' : ''} disabled={busy} onClick={() => onSend()}>{result === undefined ? 'Send' : 'Send again'}</Button>}
    </div>
  );
}

function Rules({ wall, world, list, cur, change, title }) {
  const W = WORLDS[world];
  const from = [...wall.zones, ...(world === 'one' ? ['Anywhere'] : [])];
  const hosts = world === 'one' ? { Servers: ['shop', 'files'] } : { Link: ['db'], 'Data center': ['db'] };
  const to = from.flatMap((z) => [{ value: z, label: z === 'Link' ? 'the link' : z }, ...(hosts[z] || []).map((x) => ({ value: `${z}/${x}`, label: `${W.hosts.find((y) => y.id === x).name}` }))]);
  const apps = Object.entries(APPS).filter(([k]) => (world === 'one' ? k !== 'db' : !['p443', 'files'].includes(k)));
  const up = (i, p) => change((l) => Object.assign(l[i], p));
  const move = (i, d) => change((l) => l.splice(i + d, 0, l.splice(i, 1)[0]));
  const seen = cur?.read?.map((r) => r.id) || [];
  return (
    <div class="box rules-b">
      <h2>{title}</h2>
      <ol>
        {list.map((r, i) => (
          <li key={r.id} class={cx('rule', cur && (cur.hit === r.id ? 'hit' : seen.includes(r.id) ? 'skip' : 'unread'))}>
            <span class="rn">{i + 1}</span>
            <div class="rs">
              <Select aria-label="Decision" value={r.action} onChange={(action) => up(i, { action })} options={[{ value: 'allow', label: 'Allow' }, { value: 'deny', label: 'Block' }]} style={{ color: `var(--${r.action === 'allow' ? 'green' : 'red'})`, fontWeight: 600 }} />
              <Select aria-label="What" value={r.app} onChange={(app) => up(i, { app })} options={apps.map(([value, a]) => ({ value, label: a.label }))} />
              <label><span>from</span><Select value={r.from} onChange={(f) => up(i, { from: f })} options={from.map((z) => ({ value: z, label: z === 'Link' ? 'the link' : z }))} /></label>
              <label><span>to</span><Select value={r.to} onChange={(x) => up(i, { to: x })} options={to} /></label>
            </div>
            <div class="ra">
              <button type="button" aria-label="Move up" disabled={!i} onClick={() => move(i, -1)}><ArrowUp size={15} /></button>
              <button type="button" aria-label="Move down" disabled={i === list.length - 1} onClick={() => move(i, 1)}><ArrowDown size={15} /></button>
              <button type="button" aria-label="Delete rule" onClick={() => change((l) => l.splice(i, 1))}><Trash2 size={15} /></button>
            </div>
          </li>
        ))}
        <li class={cx('rule base', cur?.hit === 'default' && 'hit')}><span class="rn"><Lock size={13} /></span><span>Everything else is blocked</span></li>
      </ol>
      <Button size="sm" icon={Plus} onClick={() => change((l) => l.push({ id: `mine-${++rid}`, action: 'allow', app: world === 'one' ? 'web' : 'db', from: wall.zones[0], to: wall.zones.length > 2 ? 'Internet' : wall.zones[1] }))}>Add a rule</Button>
    </div>
  );
}

/* ---------- the map ---------- */

const ASKS = [[DoorOpen, 'From which zone?'], [Signpost, 'To which zone?'], [ListChecks, 'Does a rule fit?'], [Stamp, 'New address?']];

function Map({ world, cur, trip, nat, showNat }) {
  const W = WORLDS[world];
  const box = useRef();
  const [pos, setPos] = useState(null);
  const src = trip?.res.src;
  const target = trip?.res.target;
  const key = !cur ? null : cur.at === 'src' ? `h:${src.id}` : cur.at === 'dst' ? (target ? `h:${target.id}` : 'z:Internet') : cur.at === 'link' ? 'z:Link' : `w:${W.walls[Number(cur.at.slice(2))].id}`;
  useLayoutEffect(() => {
    if (!key) return setPos(null);
    const f = () => {
      const e = box.current?.querySelector(`[data-k="${CSS.escape(key)}"]`);
      if (!e) return;
      const a = box.current.getBoundingClientRect();
      const b = e.getBoundingClientRect();
      const wall = key.startsWith('w:');
      setPos({ x: b.left - a.left + b.width / 2, y: wall ? b.top - a.top + 2 : b.top - a.top + b.height / 2 });
    };
    f();
    const ro = new ResizeObserver(f);
    ro.observe(box.current);
    return () => ro.disconnect();
  }, [key]);

  const wallIndex = cur?.at?.startsWith('fw') ? Number(cur.at.slice(2)) : -1;
  const light = (w, n) => {
    if (!trip || wallIndex !== w) return '';
    if (cur.light === n) return cur.ok === false ? 'no' : 'on';
    return trip.steps.slice(0, trip.steps.indexOf(cur)).some((s) => s.at === cur.at && s.light === n) ? 'past' : '';
  };
  const ZoneBox = ({ z }) => (
    <div class={cx(`m-zone c-${W.zones[z]}`, z === 'Link' && 'link')} data-k={`z:${z}`} style={{ gridArea: z.replace(/ /g, '') }}>
      <span class="m-zn">{z === 'Link' ? 'Link' : z}</span>
      {W.hosts.filter((h) => h.zone === z).map((h) => (
        <span key={h.id} data-k={`h:${h.id}`} class={cx('m-host', trip && (h === src || h === target) && 'in')}><HostIcon host={{ kind: h.kind === 'internet' ? 'server' : h.kind }} size={15} /><span>{h.name}<small class="mono">{h.ip}</small></span></span>
      ))}
    </div>
  );
  const Wall = ({ w, n }) => (
    <div class={cx('m-wall', wallIndex === n && 'busy')} data-k={`w:${w.id}`} style={{ gridArea: w.id }}>
      <b>{w.name}</b>
      <ul>{ASKS.map(([I, t], k) => <li key={t} class={light(n, k)} title={t}><I size={15} /><span>{t}</span></li>)}</ul>
      {showNat && nat.publish && n === 0 && <small class="mono">{PUBLIC}</small>}
    </div>
  );
  return (
    <div class={`box map ${world}`} ref={box}>
      {Object.keys(W.zones).map((z) => <ZoneBox key={z} z={z} />)}
      {W.walls.map((w, n) => <Wall key={w.id} w={w} n={n} />)}
      {pos && cur && (
        <div class={cx('packet', cur.ok === false && 'no', cur.back && 'back')} style={{ transform: `translate(${pos.x}px, ${pos.y}px)` }}>
          <span class="pk">{cur.ok === false ? <X size={16} /> : cur.back ? <Check size={16} /> : <Mail size={16} />}</span>
          <span class={cx('pl mono', cur.after && 'new')}>{cur.back ? 'answer' : `from ${cur.from}`}</span>
        </div>
      )}
    </div>
  );
}
