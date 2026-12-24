import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ArrowDown, ArrowUp, Check, ChevronLeft, ChevronRight, Lock, Mail, Pause, Play, Plus, RotateCcw, Trash2, X, DoorOpen, Signpost, ListChecks, Stamp, Lightbulb, ArrowRight } from 'lucide-react';
import { Button, CheckBox, LangButton, Logo, Select, ThemeButton, cx } from '../ui/kit.jsx';
import { HostIcon } from '../ui/Trace.jsx';
import { APPS, FREE, LESSONS, PUBLIC, WORLDS, compile, labFor, startState, story, zoneName } from '../data/beginner.js';
import { simulate } from '../engine/simulate.js';
import '../styles/beginner.css';
import { tr } from '../i18n.js';

const KEY = 'palo.beginner.v2';
const load = () => {
  try {
    return JSON.parse(localStorage.getItem(KEY)) || {};
  } catch {
    return {};
  }
};
const store = (patch) => {
  try {
    localStorage.setItem(KEY, JSON.stringify({ ...load(), ...patch }));
  } catch { /* progress stays for this visit */ }
};
const ALL = [...LESSONS, FREE];
let rid = 0;

export default function Beginner({ path }) {
  const [done, setDone] = useState(() => load().done || {});
  const start = ALL.findIndex((l) => l.id === path[0]);
  const [first] = useState(() => Math.max(0, LESSONS.findIndex((l) => !done[l.id]))); // fixed on arrival
  const at = start >= 0 ? start : first;
  const lesson = ALL[at];
  const recap = path[0] === 'recap';
  useEffect(() => { document.title = `${recap ? tr`Recap` : lesson.title}, Palo Rules`; scrollTo(0, 0); }, [lesson.id, recap]);
  const finish = (id) => setDone((d) => {
    const n = { ...d, [id]: true };
    store({ done: n });
    return n;
  });
  return (
    <div class="bg">
      <header class="bg-top">
        <a class="brand" href="#/" aria-label={tr`Palo Rules, back to the start`}><Logo /><span>Palo Rules</span></a>
        <nav aria-label={tr`Lessons`}>
          {LESSONS.map((l, i) => (
            <a key={l.id} href={`#/beginner/${l.id}`} class={cx(done[l.id] && 'done')} aria-current={!recap && l.id === lesson.id ? 'step' : undefined} title={l.title} aria-label={tr`Lesson ${i + 1}, ${l.title}${done[l.id] ? tr`, done` : ''}`}>{done[l.id] && (recap || l.id !== lesson.id) ? <Check size={14} /> : i + 1}</a>
          ))}
          <a href="#/beginner/free" class="free" aria-current={!recap && lesson.free ? 'step' : undefined}>{tr`Free play`}</a>
          <a href="#/beginner/recap" class="free" aria-current={recap ? 'step' : undefined}>{tr`Recap`}</a>
        </nav>
        <div class="bg-act"><a class="btn ghost hide-m" href="#/admin/dashboard">{tr`Network admin level`}</a><LangButton /><ThemeButton /></div>
      </header>
      {recap ? <Recap done={done} /> : <Lesson key={lesson.id} lesson={lesson} index={at} onDone={() => finish(lesson.id)} />}
    </div>
  );
}

/* what you learned, in both languages */
function Recap({ done }) {
  const g = load().guess || { right: 0, total: 0 };
  const n = LESSONS.filter((l) => done[l.id]).length;
  return (
    <main class="recap">
      <h1>{n === LESSONS.length ? tr`What you know now` : tr`What you know so far`}</h1>
      <p class="muted">{n}{tr` of `}{LESSONS.length}{tr` tickets closed`}{g.total > 0 && tr`, ${g.right} of ${g.total} guesses right`}{tr`. The line with the blue mark is how a network admin says it.`}</p>
      <ol>
        {LESSONS.map((l, i) => (
          <li key={l.id} class={cx('box', !done[l.id] && 'todo-l')}>
            <h2>{i + 1}. {l.title}</h2>
            {done[l.id] ? <><p>{l.takeaway}</p><p class="term">{l.term}</p></> : <a class="btn" href={`#/beginner/${l.id}`}>{tr`Open this ticket`}</a>}
          </li>
        ))}
      </ol>
      <div class="win-act"><a class="btn primary" href="#/admin/dashboard">{tr`Try the network admin level`}</a><a class="btn" href="#/beginner/free">{tr`Free play`}</a></div>
    </main>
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
  const [clue, setClue] = useState(0);
  const [nudge, setNudge] = useState(0);
  const [side, setSide] = useState(tr`from`); // free play: which end the next click on the map sets
  const showFix = () => {
    setNudge((x) => x + 1);
    setTimeout(() => document.querySelector('.nudge')?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 30);
  };
  const pickHost = (id) => {
    setFree((f) => (side === tr`from` ? { ...f, from: id } : { ...f, to: id }));
    setSide(side === tr`from` ? tr`to` : tr`from`);
    setTrip(null);
  };

  const send = (k, t, guess) => {
    const res = simulate(cfg, labFor(world), t.flow);
    if (guess !== undefined) {
      const g = load().guess || { right: 0, total: 0 };
      store({ guess: { right: g.right + (guess === res.ok ? 1 : 0), total: g.total + 1 } });
    }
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
    const words = `${step.title} ${step.text}`.length + (step.read?.length || 0) * 30;
    const t = setTimeout(() => setI((n) => n + 1), 900 + words * 17); // long enough to read it
    return () => clearTimeout(t);
  }, [playing, i, trip]);

  useEffect(() => {
    if (!trip) return undefined;
    const k = (e) => {
      if (/^(SELECT|INPUT|TEXTAREA)$/.test(e.target.tagName) || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
      e.preventDefault();
      setPlaying(false);
      setI((n) => Math.max(0, Math.min(trip.steps.length - 1, n + (e.key === 'ArrowRight' ? 1 : -1))));
    };
    addEventListener('keydown', k);
    return () => removeEventListener('keydown', k);
  }, [trip]);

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
          {lesson.idea && <details open={typeof innerWidth === 'number' && innerWidth > 900}><summary>{tr`The idea`}</summary><p>{lesson.idea}</p></details>}
          {lesson.todo && <p class="todo">{lesson.todo}</p>}
          {lesson.hints && !solved && (
            <div class="stuck">
              {lesson.hints.slice(0, clue).map((h) => <p key={h}>{h}</p>)}
              {clue < lesson.hints.length && <button type="button" class="link" onClick={() => setClue(clue + 1)}><Lightbulb size={14} />{clue ? tr`Tell me exactly what to do` : tr`I am stuck`}</button>}
            </div>
          )}
        </div>

        {W.walls.map((w) => (
          <Rules key={w.id} cfg={cfg} nudge={lesson.fix === 'rules' && nudge && (w.id === W.walls[W.walls.length - 1].id) ? nudge : 0} wall={w} world={world} list={state.rules[w.id] || []} cur={cur?.wall === w.id ? cur : null} change={(fn) => change((s) => fn(s.rules[w.id] ??= []))} title={W.walls.length > 1 ? tr`Rules of the ${w.name.toLowerCase()}` : tr`Rules, read from the top`} />
        ))}

        {lesson.nat && (
          <div key={`desk${lesson.fix === 'desk' ? nudge : 0}`} class={cx('box desk', cur?.nat && 'lit', lesson.fix === 'desk' && nudge > 0 && 'nudge')}>
            <h2>{tr`Address desk`}</h2>
            <p class="muted">{tr`Going out: replace the sender with the public address of the firewall for`}</p>
            <div class="desk-out">{Object.keys(state.nat.hide).map((z) => <CheckBox key={z} label={zoneName(z)} value={state.nat.hide[z]} onChange={(v) => change((s) => { s.nat.hide[z] = v; })} />)}</div>
            <label class="desk-in"><span class="muted">{tr`Coming in: forward `}{PUBLIC}{tr` to`}</span>
              <Select value={state.nat.publish} onChange={(v) => change((s) => { s.nat.publish = v; })} options={[{ value: '', label: tr`nobody` }, { value: 'shop', label: tr`Web shop` }, { value: 'files', label: tr`File server` }]} /></label>
          </div>
        )}
        <button type="button" class="again" onClick={() => { setState(startState(lesson)); setResults({}); setTrip(null); setGuesses({}); setClue(0); setNudge(0); }}><RotateCcw size={14} />{tr`Start this one over`}</button>
      </section>

      <section class="bg-right" ref={stageRef}>
        <div class="box tests">
          {lesson.free ? (
            <div class="free-row">
              <Select aria-label={tr`Who`} value={free.from} onChange={(from) => setFree({ ...free, from })} options={W.hosts.map((x) => ({ value: x.id, label: x.name }))} />
              <span>{tr`talks to`}</span>
              <Select aria-label={tr`Whom`} value={free.to} onChange={(to) => setFree({ ...free, to })} options={[...W.hosts.map((x) => ({ value: x.id, label: x.name })), { value: PUBLIC, label: tr`Public address ${PUBLIC}` }]} />
              <span>{tr`using`}</span>
              <Select aria-label={tr`Using`} value={free.app} onChange={(app) => setFree({ ...free, app })} options={[{ value: 'ssl', label: tr`the web` }, { value: 'ms-ds-smb', label: tr`file sharing` }, { value: 'ssh', label: tr`remote control` }, { value: 'bittorrent', label: tr`hidden file sharing app` }]} />
              <Button kind="primary" icon={Mail} disabled={free.from === free.to} onClick={() => send('free', { flow: { ...free, ...(free.app === 'bittorrent' ? { port: 443, proto: 'tcp' } : {}) }, want: null })}>{tr`Send`}</Button>
            </div>
          ) : lesson.tests.map((t, k) => (
            <TestRow key={k} t={t} result={results[k]} busy={trip?.k === k && !last} guess={guesses[k]} onSend={(g) => { if (g !== undefined) setGuesses({ ...guesses, [k]: g }); send(k, t, g); }} />
          ))}
        </div>

        <Map world={world} cur={cur} trip={trip} nat={state.nat} showNat={lesson.nat} pick={lesson.free ? { ...free, on: pickHost, side } : null} />

        {trip ? (
          <div class="box player">
            <div class="player-bar">
              <Button icon={ChevronLeft} aria-label={tr`Previous step`} disabled={!i} onClick={() => { setPlaying(false); setI(i - 1); }} />
              <Button icon={playing ? Pause : Play} aria-label={playing ? tr`Pause` : tr`Play`} onClick={() => { if (last) setI(0); setPlaying(!playing); }} />
              <Button icon={ChevronRight} aria-label={tr`Next step`} disabled={last} onClick={() => { setPlaying(false); setI(i + 1); }} />
              <div class="pips">{trip.steps.map((s, n) => <button type="button" key={n} aria-label={tr`Step ${n + 1}`} class={cx(n === i && 'on', n < i && 'past', s.ok === false && n <= i && 'no')} onClick={() => { setPlaying(false); setI(n); }} />)}</div>
            </div>
            <div class="player-in">
            <div class={cx('now', cur.ok === false && 'no')} aria-live="polite">
              <h2>{cur.title}</h2>
              <p>{cur.text}</p>
              {cur.read?.length > 0 && <ol class="read">{cur.read.map((r, n) => <li key={r.id} class={r.hit ? 'hit' : ''}><b>{n + 1}. {r.text}</b><span>{r.hit ? r.why : tr`Skipped: ${r.why}.`}</span></li>)}</ol>}
            {last && (
              <div class={cx('end', trip.res.ok ? 'ok' : 'no')}>
                <span class="end-i">{trip.res.ok ? <Check size={16} /> : <X size={16} />}</span>
                <p><b>{trip.res.ok ? tr`It got through.` : trip.res.status === 'reset' ? tr`It arrived and was refused.` : tr`It did not get through.`}</b>{!lesson.free && <> {trip.guess !== undefined && (trip.guess === trip.res.ok ? tr`You guessed right. ` : tr`Not what you guessed, step back to see why. `)}{fits ? tr`This is what the ticket wants.` : trip.res.ok ? tr`The ticket wants this stopped.` : tr`The ticket wants this to work.`}{!fits && <> <button type="button" class="link" onClick={showFix}>{tr`Show me where to fix it`}</button></>}</>}</p>
              </div>
            )}
            </div>
            <Screen res={trip.res} done={last} />
            </div>
          </div>
        ) : !solved && <div class="box player wait"><p class="muted">{lesson.free ? side === tr`from` ? tr`Click on the map who talks, then who they talk to. Or use the line above.` : tr`Now click who they talk to.` : tr`Make a guess above and the packet leaves. You will see every question the firewall asks.`}</p></div>}

        {solved && (!trip || last) && (
          <div class="box win">
            <h2>{tr`Ticket closed`}</h2>
            <p>{lesson.takeaway}</p>
            <p class="muted">{tr`On a real firewall: `}{lesson.term}</p>
            <div class="win-act">
              {next && !next.free && <a class="btn primary" href={`#/beginner/${next.id}`}>{tr`Next: `}{next.title}</a>}
              {(!next || next.free) && <><a class="btn primary" href="#/beginner/recap">{tr`See everything you learned`}</a><a class="btn" href="#/admin/dashboard">{tr`Try the network admin level`}</a></>}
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
  const body = !done ? <div class="sc-wait"><i /><span>{tr`Connecting`}</span></div>
    : flow.app === 'ssl' ? (ok ? <div class="sc-page"><b>{to}</b><i /><i /><i class="s" /></div> : <div class="sc-fail"><b>{tr`This page cannot be reached`}</b><span>{slow ? tr`It took too long to answer.` : tr`It refused the connection.`}</span></div>)
    : flow.app === 'ms-ds-smb' ? (ok ? <ul class="sc-list"><li>{tr`Contracts`}</li><li>{tr`Budget.xlsx`}</li><li>{tr`Holiday plan.docx`}</li></ul> : <div class="sc-fail"><b>{tr`Cannot open the folder`}</b><span>{to}{tr` does not answer.`}</span></div>)
    : flow.app === 'postgres' ? (ok ? <ul class="sc-list"><li>{tr`Pallets `}<em>412</em></li><li>{tr`Boxes `}<em>9 860</em></li><li>{tr`Tape `}<em>77</em></li></ul> : <div class="sc-fail"><b>{tr`No data`}</b><span>{tr`The database does not answer.`}</span></div>)
    : flow.app === 'bittorrent' ? <div class={ok ? 'sc-page' : 'sc-fail'}><b>{ok ? tr`Sharing 214 files` : tr`No connection`}</b><span>{ok ? tr`with a stranger` : tr`The app found nobody.`}</span></div>
    : <pre class="sc-term">{ok ? tr`Connected to ${to}\n$ _` : tr`Connecting to ${to}\n${slow ? tr`timed out` : tr`refused`}`}</pre>;
  const app = { ssl: tr`Browser`, 'ms-ds-smb': tr`Shared folder`, postgres: tr`Stock app`, bittorrent: tr`Sharing app` }[flow.app] || tr`Remote control`;
  return (
    <figure class={cx('screen', done && (ok ? 'ok' : 'no'))}>
      <figcaption>{{ lena: tr`On Lena's laptop`, guest: tr`On the visitor's phone`, customer: tr`On the customer's screen`, stranger: tr`On the stranger's screen` }[src.id] || src.name}</figcaption>
      <div class="sc"><span class="sc-bar">{app}</span>{body}</div>
    </figure>
  );
}

function TestRow({ t, result, busy, guess, onSend }) {
  const fits = result === t.want;
  return (
    <div class={cx('test', result !== undefined && (fits ? 'ok' : 'no'))}>
      <span class="ti">{result === undefined ? <Mail size={14} /> : fits ? <Check size={14} /> : <X size={14} />}</span>
      <div class="tl"><b>{t.label}</b><span class="muted">{t.want ? tr`Should work` : tr`Should be stopped`}</span></div>
      {guess === undefined ? (
        <div class="tg"><span class="muted">{tr`What happens now?`}</span><Button size="sm" onClick={() => onSend(true)}>{tr`It passes`}</Button><Button size="sm" onClick={() => onSend(false)}>{tr`It stops`}</Button></div>
      ) : <Button size="sm" kind={result === undefined ? 'primary' : ''} disabled={busy} onClick={() => onSend()}>{result === undefined ? tr`Send` : tr`Send again`}</Button>}
    </div>
  );
}

// A word in the sentence that opens a list. The real select sits on top, invisible, so every browser and
// screen reader treats it as a normal one while the text keeps its own width.
function Word({ label, value, onChange, options, color }) {
  const cur = options.find((o) => o.value === value);
  return (
    <span class={cx('word', color && `c-${color}`)}>
      <span aria-hidden="true">{cur?.label || value}</span>
      <select aria-label={label} value={value} onChange={(e) => onChange(e.currentTarget.value)}>{options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
    </span>
  );
}

function Rules({ wall, world, list, cur, change, title, cfg, nudge }) {
  const W = WORLDS[world];
  const zone = (z) => (z === 'Link' ? tr`the link` : zoneName(z));
  const from = [...wall.zones, ...(world === 'one' ? ['Anywhere'] : [])];
  const hosts = world === 'one' ? { Servers: ['shop', 'files'] } : { Link: ['db'], 'Data center': ['db'] };
  const to = from.flatMap((z) => [{ value: z, label: zone(z) }, ...(hosts[z] || []).map((x) => ({ value: `${z}/${x}`, label: `${W.hosts.find((y) => y.id === x).name}` }))]);
  const apps = Object.entries(APPS).filter(([k]) => (world === 'one' ? k !== 'db' : !['p443', 'files'].includes(k)));
  const color = (z) => W.zones[z.split('/')[0]] || 'gray';
  const up = (i, p) => change((l) => Object.assign(l[i], p));
  const move = (i, d) => change((l) => l.splice(i + d, 0, l.splice(i, 1)[0]));
  const seen = cur?.read?.map((r) => r.id) || [];
  return (
    <div key={nudge} class={cx('box rules-b', nudge > 0 && 'nudge')}>
      <h2>{title}</h2>
      <ol>
        {list.map((r, i) => (
          <li key={r.id} class={cx('rule', cur && (cur.hit === r.id ? 'hit' : seen.includes(r.id) ? 'skip' : 'unread'))}>
            <span class="rn">{i + 1}</span>
            <p class="rs">
              <Word label={tr`Decision`} value={r.action} color={r.action === 'allow' ? 'green' : 'red'} onChange={(action) => up(i, { action })} options={[{ value: 'allow', label: tr`Allow` }, { value: 'deny', label: tr`Block` }]} />{' '}
              <Word label={tr`What`} value={r.app} onChange={(app) => up(i, { app })} options={apps.map(([value, a]) => ({ value, label: a.label }))} />{tr` from `}
              <Word label={tr`From`} value={r.from} color={color(r.from)} onChange={(f) => up(i, { from: f })} options={from.map((z) => ({ value: z, label: zone(z) }))} />{tr` to `}
              <Word label={tr`To`} value={r.to} color={color(r.to)} onChange={(x) => up(i, { to: x })} options={to} />
            </p>
            <div class="ra">
              {list.length > 1 && <><button type="button" aria-label={tr`Move up`} title={tr`Move up`} disabled={!i} onClick={() => move(i, -1)}><ArrowUp size={15} /></button>
                <button type="button" aria-label={tr`Move down`} title={tr`Move down`} disabled={i === list.length - 1} onClick={() => move(i, 1)}><ArrowDown size={15} /></button></>}
              <button type="button" aria-label={tr`Delete rule`} title={tr`Delete`} onClick={() => change((l) => l.splice(i, 1))}><Trash2 size={15} /></button>
            </div>
          </li>
        ))}
        <li class={cx('rule base', cur?.hit === 'default' && 'hit')}><span class="rn"><Lock size={13} /></span><span>{tr`Everything else is blocked`}</span></li>
      </ol>
      <Button size="sm" icon={Plus} onClick={() => change((l) => l.push({ id: `mine-${++rid}`, action: 'allow', app: world === 'one' ? 'web' : 'db', from: wall.zones[0], to: wall.zones.length > 2 ? 'Internet' : wall.zones[1] }))}>{tr`Add a rule`}</Button>
      <Real wall={wall} cfg={cfg} />
    </div>
  );
}

// The same rules the way the admin level, and a real firewall, writes them.
function Real({ wall, cfg }) {
  const nat = cfg.nat[wall.id] || [];
  const row = (k, v) => <div key={k}><dt>{k}</dt><dd>{v.join(', ')}</dd></div>;
  return (
    <details class="real">
      <summary>{tr`How a real firewall writes this`}</summary>
      <ol>
        {cfg.security[wall.id].map((r, i) => (
          <li key={r.id}><b>Security rule {i + 1}</b><dl>{[['Source zone', r.from], ['Destination zone', r.to], ['Destination address', r.dst], ['Application', r.app], ['Service', r.service], ['Action', [r.action]]].map(([k, v]) => row(k, v))}</dl></li>
        ))}
        <li><b>interzone-default</b><dl>{row('Action', ['deny'])}</dl></li>
        {nat.map((r) => (
          <li key={r.id}><b>NAT rule</b><dl>{[['Source zone', r.from], ['Destination zone', [r.to]], ['Destination address', r.dst], r.dType === 'static' ? ['Destination translation', [r.dAddr]] : ['Source translation', ['dynamic IP and port, public address']]].map(([k, v]) => row(k, v))}</dl></li>
        ))}
      </ol>
    </details>
  );
}

/* ---------- the map ---------- */

const ASKS = [[DoorOpen, tr`From which zone?`], [Signpost, tr`To which zone?`], [ListChecks, tr`Does a rule fit?`], [Stamp, tr`New address?`]];

function Map({ world, cur, trip, nat, showNat, pick }) {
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
      <span class="m-zn">{zoneName(z)}</span>
      {W.hosts.filter((h) => h.zone === z).map((h) => {
        const El = pick ? 'button' : 'span';
        const role = pick && !trip && (pick.from === h.id ? 'who' : pick.to === h.id && pick.side === tr`from` ? 'whom' : '');
        return (
          <El key={h.id} type={pick ? 'button' : undefined} onClick={pick ? () => pick.on(h.id) : undefined} data-k={`h:${h.id}`} class={cx('m-host', ((trip && (h === src || h === target)) || role) && 'in', pick && 'can')}>
            <HostIcon host={{ kind: h.kind === 'internet' ? 'server' : h.kind }} size={15} /><span>{h.name}<small class="mono">{h.ip}</small></span>
          </El>
        );
      })}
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
          <span class={cx('pl mono', cur.after && 'new')}>{cur.back ? tr`answer` : tr`from ${cur.from}`}</span>
        </div>
      )}
    </div>
  );
}
