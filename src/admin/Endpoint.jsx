import { useEffect, useRef, useState } from 'preact/hooks';
import { ArrowRight, Globe, Lock, Unlock, RotateCw, ShieldAlert, Terminal as TerminalIcon, Star, AlertTriangle } from 'lucide-react';
import { Button, Segmented, Select, cx } from '../ui/kit.jsx';
import { commandFor, exec, knownNames, parseUrl, prompt, symptom, webFlow, COMMANDS } from '../engine/shell.js';
import { resolveTarget } from '../engine/simulate.js';
import { TICKETS } from '../data/tickets.js';
import { get, editLab, onCall, openTrace, run, useStore } from '../store.js';
import { tr } from '../i18n.js';

const verdict = (r) => {
  const s = r.sessions[r.sessions.length - 1];
  if (!r.sessions.length) return r.ok ? tr`The firewall was not involved` : r.summary;
  const rules = r.sessions.filter((x) => x.rule).map((x) => `${x.rule} (${x.vsys})`).join(tr`, then `);
  return r.status === 'denied' ? tr`Stopped by ${s.rule} in ${s.vsys}` : r.ok ? tr`Allowed by ${rules}` : r.summary;
};
function WhyLink({ r }) {
  const quiet = useStore((s) => onCall(s));
  return <button type="button" class={cx('why', r.ok ? 'ok' : 'no')} onClick={() => openTrace(r)}>{quiet ? (r.ok ? tr`It works` : tr`It fails, and that is all a user can tell you`) : verdict(r).replace(/\.$/, '')}. <u>{tr`See the trip`}{quiet && tr` (counts as a peek)`}</u></button>;
}

export function Endpoint({ initial }) {
  const lab = useStore((s) => s.lab);
  const [id, setId] = useState(initial || 'pc-finance01');
  const [app, setApp] = useState('term');
  useEffect(() => { if (initial) setId(initial); }, [initial]);
  const host = lab.hosts.find((h) => h.id === id) || lab.hosts[0];
  const screen = ['pc', 'phone'].includes(host.kind) || host.id === 'visitor';
  const mode = screen ? app : 'term';
  const items = (f) => lab.hosts.filter(f).map((h) => ({ value: h.id, label: `${h.name}${h.user ? `, ${h.user.split('\\').pop()}` : ''}` }));
  return (
    <div class="ep">
      <div class="ep-head">
        <Select aria-label={tr`Machine`} value={host.id} onChange={setId} options={[{ group: tr`Workstations`, items: items((h) => ['pc', 'phone'].includes(h.kind) && !h.internet) }, { group: tr`Servers`, items: items((h) => !['pc', 'phone'].includes(h.kind) && !h.internet) }, { group: 'Internet', items: items((h) => h.internet) }]} />
        {screen && <Segmented label={tr`Program`} value={mode} onChange={setApp} options={[{ value: 'term', label: <><TerminalIcon size={14} />{tr` Terminal`}</> }, { value: 'web', label: <><Globe size={14} />{tr` Browser`}</> }]} />}
      </div>
      <div style={mode === 'term' ? '' : 'display:none'}><Terminal key={host.id} host={host} /></div>
      {screen && <div style={mode === 'web' ? '' : 'display:none'}><Browser key={host.id} host={host} /></div>}
      <p class="muted ep-foot">{tr`Uses the running config, and every connection shows up in Monitor.`}</p>
    </div>
  );
}

/* ---------- terminal ---------- */

const TRY = { 'pc-finance01': ['curl https://saas.example.com', 'lpr -H prn-floor1 report.pdf'], 'adm-jump01': ['ssh file01', 'ssh wiki01'], 'bkp01': ['ssh file01', 'sftp -P 2222 sftp.partner.example'], 'pc-dev01': ['ssh uat01', 'traceroute uat01'], 'mon01': ['ping 10.10.10.1', 'ping dc01'], 'visitor': ['curl https://www.northpier.example', 'nc -vz 203.0.113.10 443'], 'vpn-paul': ['smbclient //file01/share', 'traceroute file01'], 'ci01': ['curl https://github.com', 'curl https://saas.example.com'], 'app01': ['psql -h db01', 'ssh bkp01'], 'wiki01': ['ip route', 'ip addr'] };

// Whatever is on the desk comes first: the open incident, then the open ticket.
function suggestions(s, host) {
  const flows = s.incident ? [s.incident.flow] : (TICKETS.find((t) => t.id === s.ticket)?.checks || []).map((c) => c.flow).filter(Boolean);
  const mine = flows.filter((f) => f.from === host.id).map(commandFor);
  return [...new Set([...mine, ...(TRY[host.id] || ['ip addr', 'ping dc01'])])].slice(0, 5);
}

function Terminal({ host }) {
  const lab = useStore((s) => s.lab);
  const [rows, setRows] = useState([]);
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [stack, setStack] = useState([{ id: host.id }]);
  const hist = useRef({ list: [], at: 0 });
  const box = useRef();
  const field = useRef();
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; }, [rows, busy]);

  const top = stack[stack.length - 1];
  const me = lab.hosts.find((h) => h.id === top.id) || host;
  const wait = (ms) => new Promise((f) => setTimeout(f, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : ms));

  const enter = async (cmd) => {
    const t = cmd.trim();
    setText('');
    setRows((r) => [...r, { p: prompt(me, top.as), text: t }]);
    if (!t) return;
    hist.current = { list: [...hist.current.list, t], at: hist.current.list.length + 1 };
    const s = get();
    const res = exec(t, { cfg: s.running, lab: s.lab, host: me, recent: s.recent });
    if (res.clear) return setRows([]);
    if (res.result) run(res.result.flow); // same flow again, this time recorded in the logs
    setBusy(true);
    for (const o of res.out) {
      if (o.d) await wait(o.d);
      if (!alive.current) return;
      if (o.text) setRows((r) => [...r, o]);
    }
    if (res.result) setRows((r) => [...r, { why: res.result }]);
    if (res.gateway) editLab(tr`Default gateway of ${me.name} set to ${res.gateway}`, (l) => { l.hosts.find((h) => h.id === me.id).gw = res.gateway; });
    if (res.enter) setStack((x) => [...x, { id: res.enter.id, as: res.as }]);
    if (res.exit) {
      if (stack.length > 1) {
        setRows((r) => [...r, { text: `Connection to ${me.name} closed.`, k: 'dim' }]);
        setStack((x) => x.slice(0, -1));
      } else setRows((r) => [...r, { text: tr`You are at the keyboard of this machine. Pick another one above.`, k: 'dim' }]);
    }
    setBusy(false);
    setTimeout(() => field.current?.focus(), 0);
  };

  const key = (e) => {
    const h = hist.current;
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      h.at = Math.max(0, Math.min(h.list.length, h.at + (e.key === 'ArrowUp' ? -1 : 1)));
      setText(h.list[h.at] || '');
    } else if (e.key === 'Tab' && text.trim()) {
      const m = /([^\s/@]*)$/.exec(text)[1];
      const pool = text.trim().includes(' ') ? knownNames(lab) : Object.keys(COMMANDS);
      const hit = m && pool.filter((n) => n.startsWith(m));
      if (hit?.length) {
        e.preventDefault();
        if (hit.length === 1) setText(text.slice(0, text.length - m.length) + hit[0]);
        else setRows((r) => [...r, { text: hit.join('  '), k: 'dim' }]);
      }
    }
  };

  return (
    <div class="term" ref={box} onClick={() => !String(getSelection()) && field.current?.focus()}>
      {!rows.length && <p class="dim">{me.name}, {me.ip}{tr`. Type help, or start with:`}</p>}
      {!rows.length && <div class="try">{suggestions(get(), host).map((c) => <button type="button" key={c} onClick={() => enter(c)}>{c}</button>)}</div>}
      {rows.map((r, i) => r.why ? <WhyLink key={i} r={r.why} /> : r.p !== undefined ? <pre key={i}><b class={cx(r.p.includes(host.name) ? '' : 'far')}>{r.p}</b> {r.text}</pre> : <pre key={i} class={r.k}>{r.text}</pre>)}
      {busy ? <pre class="caret">&nbsp;</pre> : (
        <form onSubmit={(e) => { e.preventDefault(); enter(text); }}>
          <b class={cx(stack.length > 1 && 'far')}>{prompt(me, top.as)}</b>
          <input ref={field} value={text} onInput={(e) => setText(e.currentTarget.value)} onKeyDown={key} aria-label={tr`Command`} autocomplete="off" autocapitalize="off" spellcheck={false} />
        </form>
      )}
    </div>
  );
}

/* ---------- browser ---------- */

const MARKS = ['https://www.northpier.example', 'https://github.com', 'https://portal.azure.com', 'https://saas.example.com', 'https://bank.example.com', 'http://files.example.org', 'https://files.example.org', 'http://casino.example.com', 'https://wiki01', 'https://uat01'];

function Browser({ host }) {
  const lab = useStore((s) => s.lab);
  const [url, setUrl] = useState('');
  const [page, setPage] = useState(null);
  const [load, setLoad] = useState(false);
  const [file, setFile] = useState(null);
  const timer = useRef();
  useEffect(() => () => clearTimeout(timer.current), []);
  const open = (text) => {
    const u = parseUrl(text);
    setFile(null);
    if (!u) return setPage({ kind: 'bad', text });
    const full = `${u.scheme}://${u.host}${[443, 80].includes(u.port) && (u.port === 443) === (u.scheme === 'https') ? '' : `:${u.port}`}${u.path === '/' ? '' : u.path}`;
    setUrl(full);
    const r = resolveTarget(lab, u.host) ? run(webFlow(lab, host.id, u)) : null;
    const s = r ? symptom(r) : 'dns';
    setLoad(true);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      setLoad(false);
      setPage({ kind: s, u, r });
    }, s === 'timeout' ? 1500 : 350);
  };
  const fetchFile = (name, payload) => {
    const r = run(webFlow(lab, host.id, page.u, payload));
    setFile({ name, r });
  };
  const secure = page?.kind === 'ok' && page.u.scheme === 'https';
  const dec = page?.r?.sessions.some((x) => x.decrypted);
  return (
    <div class="web">
      <form class="web-bar" onSubmit={(e) => { e.preventDefault(); open(url); }}>
        <button type="button" aria-label={tr`Reload`} onClick={() => url && open(url)}><RotateCw size={15} className={load ? 'spin' : ''} /></button>
        <label>{page?.kind === 'ok' ? secure ? <Lock size={13} /> : <Unlock size={13} /> : <Globe size={13} />}
          <input value={url} onInput={(e) => setUrl(e.currentTarget.value)} placeholder={tr`Type an address, for example www.northpier.example`} aria-label="Address" autocomplete="off" autocapitalize="off" spellcheck={false} /></label>
        <button type="submit" aria-label={tr`Go`}><ArrowRight size={16} /></button>
      </form>
      <div class="web-page">
        {load && <div class="web-load"><i /></div>}
        {!page && !load && <div class="marks">{MARKS.map((m) => <button type="button" key={m} onClick={() => open(m)}><Star size={14} />{m}</button>)}</div>}
        {page && <Page page={page} dec={dec} file={file} download={fetchFile} />}
      </div>
      {page?.r && !load && <WhyLink r={page.r} />}
    </div>
  );
}

const ERR = {
  timeout: [tr`took too long to respond`, 'ERR_CONNECTION_TIMED_OUT'], refused: [tr`refused to connect`, 'ERR_CONNECTION_REFUSED'], reset: [tr`closed the connection unexpectedly`, 'ERR_CONNECTION_RESET'],
};

function Page({ page, dec, file, download }) {
  const { kind, u, r } = page;
  if (kind === 'bad') return <Err title={tr`This is not an address`} text={tr`"${page.text}" cannot be opened.`} code="ERR_INVALID_URL" />;
  if (kind === 'dns') return <Err title={tr`This site can't be reached`} text={tr`${u.host} does not exist. Check the spelling.`} code="ERR_NAME_NOT_RESOLVED" />;
  const urlHit = r.threats.find((t) => t.type === 'url');
  if (kind === 'reset' && r.status === 'threat' && urlHit && (u.scheme === 'http' || dec)) {
    return <div class="blockpage"><ShieldAlert size={28} /><h3>Web page blocked</h3><p>Access to this page is not allowed by company policy.</p><p class="mono">User: {r.sessions[0]?.user || 'unknown'}<br />Category: {urlHit.name.replace('URL category ', '')}</p></div>;
  }
  if (kind !== 'ok') return <Err title={tr`This site can't be reached`} text={`${u.host} ${ERR[kind][0]}.`} code={ERR[kind][1]} />;
  return <Site host={r.target} u={u} dec={dec} file={file} download={download} />;
}

const Err = ({ title, text, code }) => <div class="web-err"><AlertTriangle size={26} /><h3>{title}</h3><p>{text}</p><p class="mono">{code}</p></div>;

const SITES = {
  web01: ['Northpier Logistics', 'Freight that arrives. Track a shipment, ask for a quote.'], 'saas.example.com': ['Timesheets', 'Week 52. 32 hours logged, 8 to go.'], 'bank.example.com': ['Example Bank', 'Sign in to see your accounts.'],
  'casino.example.com': ['Lucky Example', 'Spin now, regret later.'], wiki01: ['Northpier wiki', 'Last edited page: "Why we have three vsys".'], uat01: ['Warehouse app, test version', 'Build 412, deployed this morning.'], app01: ['Warehouse app', '1 204 parcels in stock.'], 'prn-floor1': ['Printer, first floor', 'Toner 62 percent. Tray 2 is empty.'], mon01: ['Monitoring', 'All probes green, except the one in your ticket.'],
};

function Site({ host, u, dec, file, download }) {
  const files = host?.id === 'files.example.org';
  const [title, text] = SITES[host?.id] || (host?.internet && [host.name, tr`The site answers. In real life its page would be here.`]) || [host?.name || tr`Firewall web interface`, tr`The page loads.`];
  return (
    <div class="site">
      <h3>{files ? tr`File depot` : title}</h3>
      <p>{files ? tr`Three files to see what your security profiles do.` : text}</p>
      {files && <ul>{[['report.pdf', ''], ['eicar.com', 'eicar'], ['setup.exe', 'exe']].map(([n, p]) => <li key={n}><span>{n}</span><button type="button" onClick={() => download(n, p)}>{tr`Download`}</button></li>)}</ul>}
      {file && <p class={cx('dl', file.r.ok ? 'ok' : 'no')}>{file.r.ok ? `${file.name} downloaded.` : `${file.name} failed: the connection was reset.`} <button type="button" onClick={() => openTrace(file.r)}>Why</button></p>}
      {u.scheme === 'https' && <p class="cert">Certificate issued by {dec ? `${get().running.hostname}, so the firewall reads this page` : 'Example Public CA'}</p>}
    </div>
  );
}
