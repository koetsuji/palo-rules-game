import { useEffect, useRef, useState } from 'preact/hooks';
import { cli, nextWords } from '../engine/cli.js';
import { get, set, useStore } from '../store.js';
import { tr } from '../i18n.js';

// Survives a page change inside the console, like a session left open in another window.
const session = { rows: [], list: [] };

export function CommandLine() {
  const host = useStore((s) => s.running.hostname);
  const vsys = useStore((s) => s.cliVsys);
  const inc = useStore((s) => s.incident);
  const [rows, show] = useState(session.rows);
  const [text, setText] = useState('');
  const at = useRef(session.list.length);
  const box = useRef();
  const field = useRef();
  const add = (l) => show((r) => (session.rows = [...r, ...l].slice(-600)));
  useEffect(() => { box.current.scrollTop = box.current.scrollHeight; }, [rows]);
  useEffect(() => field.current.focus({ preventScroll: true }), []);
  const prompt = `admin@${host}${vsys === 'none' ? '' : `-${vsys}`}>`;

  const enter = (line) => {
    setText('');
    const s = get();
    const res = cli(line, { cfg: s.running, lab: s.lab, logs: s.logs, recent: s.recent, counters: s.counters, vsys: s.cliVsys });
    if (line.trim()) session.list = [...session.list, line.trim()];
    at.current = session.list.length;
    if (res.exit) return show((session.rows = []));
    add([{ p: prompt, text: line }, ...res.out]);
    if (res.vsys) set({ cliVsys: res.vsys });
    if (res.resetCounters) set({ counters: {} });
    return undefined;
  };
  const key = (e) => {
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      at.current = Math.max(0, Math.min(session.list.length, at.current + (e.key === 'ArrowUp' ? -1 : 1)));
      setText(session.list[at.current] || '');
    } else if (e.key === '?' || (e.key === 'Tab' && text.trim())) {
      e.preventDefault();
      const hit = nextWords(text);
      if (e.key === 'Tab' && hit.length === 1 && !hit[0].startsWith('<')) setText(text.replace(/\S*$/, '') + hit[0] + ' ');
      else add([{ p: prompt, text: `${text}${e.key === '?' ? '?' : ''}` }, ...(hit.length ? hit : ['<Enter>']).map((h) => ({ text: `  ${h}` }))]);
    }
  };

  const f = inc && !inc.closed ? inc.flow : null;
  const start = [f ? `show session all filter source ${ipOf(f.from)}` : 'show session all', 'show routing route virtual-router vr-corp', 'show arp all | match incomplete', 'show counter global filter delta yes severity drop', 'test security-policy-match from Office-Trust to Interco_Vsys source 10.10.20.62 destination 10.30.140.10 protocol 6 destination-port 22'];
  return (
    <section class="page">
      <h1 class="vh">Command Line</h1>
      <div class="term tall" ref={box} onClick={() => !String(getSelection()) && field.current.focus()}>
        {!rows.length && <p class="dim">{tr`Type ? to see what can follow, Tab to complete, help for the whole list. Or start with:`}</p>}
        {!rows.length && <div class="try">{start.map((c) => <button type="button" key={c} onClick={() => enter(c)}>{c}</button>)}</div>}
        {rows.map((r, i) => (r.p ? <pre key={i}><b>{r.p}</b> {r.text}</pre> : <pre key={i} class="wide">{r.text || ' '}</pre>))}
        <form onSubmit={(e) => { e.preventDefault(); enter(text); }}>
          <b>{prompt}</b>
          <input ref={field} value={text} onInput={(e) => setText(e.currentTarget.value)} onKeyDown={key} aria-label={tr`Command`} autocomplete="off" autocapitalize="off" spellcheck={false} />
        </form>
      </div>
    </section>
  );
}
const ipOf = (name) => get().lab.hosts.find((h) => h.name === name || h.id === name)?.ip || name;
