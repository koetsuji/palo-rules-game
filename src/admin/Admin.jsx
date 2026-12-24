import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import {
  Activity, AppWindow, Boxes, Bug, Cable, CalendarClock, ChevronDown, ChevronRight, Cog, Download, FileLock2, FileText, FileX2, Filter, FlaskConical, FolderCog, FolderTree, Globe, HelpCircle, Laptop, Layers, ListPlus, LogOut, MonitorSmartphone, Network, PlugZap, RotateCcw, Route, Router, Save, ScrollText, Search, ClipboardCheck, Siren, Terminal, Server, Settings2, Shield, ShieldAlert, ShieldCheck, ShieldX, Shuffle, Tags, Ticket as TicketIcon, Undo2, Unlock, Upload, Users,
} from 'lucide-react';
import { Action, Button, Dialog, Field, Input, Logo, Segmented, Select, LangButton, ThemeButton, Zone, cx } from '../ui/kit.jsx';
import { Trace } from '../ui/Trace.jsx';
import { Collection } from './Grid.jsx';
import { Topology } from './Topology.jsx';
import { Challenge, CommitDialog, Sheet, Tester, Tickets, Trip } from './Panels.jsx';
import { Endpoint } from './Endpoint.jsx';
import { CommandLine } from './Cli.jsx';
import { SCHEMAS, zoneColor } from './schema.jsx';
import { TICKETS } from '../data/tickets.js';
import { FILTER_FIELDS, parseFilter } from '../engine/filter.js';
import { practice } from '../engine/practice.js';
import { LANG, tr } from '../i18n.js';
import { Find } from './Find.jsx';
import { ambient, onCall, changes, edit, go, loadConfig, openTrace, resetLab, revert, saveSnapshot, set, toast, undo, useStore } from '../store.js';
import '../styles/admin.css';

/* ---------- navigation: same tabs, names and order as the real console ---------- */

const P = (id, icon, color, label) => ({ id, icon, color, label: label || SCHEMAS[id].title });
const NAV = [
  { id: 'dashboard', label: 'Dashboard', pages: [] },
  { id: 'monitor', label: 'Monitor', pages: [{ group: 'Logs', icon: ScrollText, color: 'blue', pages: [P('traffic', Activity, 'green', 'Traffic'), P('threat', ShieldAlert, 'red', 'Threat'), P('audit', Settings2, 'blue', 'Configuration')] }] },
  { id: 'policies', label: 'Policies', vsys: true, pages: [P('security', ShieldCheck, 'red'), P('nat', Shuffle, 'blue'), P('pbf', Route, 'amber'), P('decryption', Unlock, 'amber'), { group: 'Policy Optimizer', icon: ClipboardCheck, color: 'green', pages: [P('practice', ClipboardCheck, 'green', tr`Best Practice Check`)] }] },
  { id: 'objects', label: 'Objects', vsys: true, pages: [
    P('addresses', Laptop, 'blue'), P('addressGroups', FolderTree, 'amber'), P('apps', AppWindow, 'blue'), P('appGroups', Boxes, 'amber'), P('appFilters', Filter, 'blue'), P('services', Cog, 'amber'), P('serviceGroups', FolderCog, 'amber'), P('tags', Tags, 'blue'), P('edls', ListPlus, 'green'),
    { group: 'Custom Objects', icon: Shield, color: 'blue', pages: [P('urlCats', Globe, 'green')] },
    { group: 'Security Profiles', icon: Shield, color: 'blue', pages: [P('avProfiles', Bug, 'red'), P('spyProfiles', ShieldX, 'amber'), P('vulnProfiles', ShieldAlert, 'blue'), P('urlProfiles', Globe, 'green'), P('fileProfiles', FileX2, 'blue')] },
    P('profileGroups', Layers, 'amber'), P('schedules', CalendarClock, 'blue'),
  ] },
  { id: 'network', label: 'Network', vsys: true, pages: [P('interfaces', Cable, 'blue'), P('zones', Network, 'amber'), P('vrs', Router, 'blue'), { group: 'Network Profiles', icon: FileLock2, color: 'blue', pages: [P('mgmtProfiles', PlugZap, 'red')] }] },
  { id: 'device', label: 'Device', pages: [P('setup', Settings2, 'blue', 'Setup'), P('operations', Save, 'amber', 'Operations'), P('cli', Terminal, 'blue', 'Command Line'), P('vsys', Server, 'blue'), P('userGroups', Users, 'green')] },
  { id: 'lab', label: 'Lab', pages: [P('endpoints', MonitorSmartphone, 'green', 'Endpoints'), P('hosts', Laptop, 'blue'), P('vlans', Network, 'amber'), P('test', FlaskConical, 'blue', 'Traffic Test')] },
];
const flat = (l) => l.flatMap((p) => p.pages || [p]);
const NO_VSYS = ['vrs', 'mgmtProfiles', 'practice'];
const INTRO = { practice: tr`Things that work and that an auditor would still circle in red.`, traffic: tr`One line per session and per vsys. Click a value to filter on it, click the time to open the entry.`, threat: tr`What the security profiles saw. Empty means nothing was inspected, not that nothing happened.`, audit: tr`Everything you changed, latest first.`, endpoints: tr`Sit down at any machine and try it for real.`, test: tr`Send one session through the firewall and read every decision it takes.`, operations: tr`Loading fills the candidate config, you still have to commit.`, setup: tr`General settings of the box.`, cli: tr`What you would type over SSH on the firewall. It reads the running config and the latest sessions.` };

const filled = (s, id) => {
  const c = SCHEMAS[id];
  if (!c) return id === 'traffic' ? s.logs.length > 0 : id === 'threat' ? s.threats.length > 0 : id === 'audit' ? s.audit.length > 0 : false;
  const l = c.scope === 'lab' ? s.lab[id] : c.scope === 'rule' ? s.candidate[id][s.vsys] : s.candidate[id];
  return l.some((o) => (c.scope === 'object' ? o.loc === 'shared' || o.loc === s.vsys : true));
};

function Tree({ tab, page, link }) {
  const s = useStore();
  const [shut, setShut] = useState([]);
  const Item = ({ p, deep }) => (
    <a href={link(tab.id, p.id)} class={cx(deep && 'deep')} aria-current={p.id === page ? 'page' : undefined}>
      <span class={`tree-i c-${p.color}`}><p.icon size={16} /></span><span class="tree-l">{p.label}</span>{filled(s, p.id) && <i class="tree-d" title={tr`Has entries`} />}
    </a>
  );
  return (
    <nav class="side" aria-label={tab.label}>
      {tab.pages.map((p) => {
        if (!p.pages) return <Item key={p.id} p={p} />;
        const closed = shut.includes(p.group);
        return (
          <div key={p.group}>
            <button type="button" class="tree-g" aria-expanded={!closed} onClick={() => setShut(closed ? shut.filter((x) => x !== p.group) : [...shut, p.group])}>
              {closed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}<span class={`tree-i c-${p.color}`}><p.icon size={16} /></span>{p.group}
            </button>
            {!closed && p.pages.map((x) => <Item key={x.id} p={x} deep />)}
          </div>
        );
      })}
    </nav>
  );
}

export default function Admin({ path }) {
  const [tabId, pageId] = path;
  const tab = NAV.find((t) => t.id === tabId) || NAV[0];
  const pages = flat(tab.pages);
  const page = pages.some((p) => p.id === pageId) ? pageId : pages[0]?.id || '';
  const s = useStore();
  const [committing, setCommitting] = useState(false);
  const n = useMemo(() => (s.running === s.candidate ? 0 : changes().length), [s.running, s.candidate]);
  const main = useRef();
  useEffect(() => { document.title = `${pages.find((p) => p.id === page)?.label || tab.label}, Palo Rules`; if (main.current) main.current.scrollTop = 0; }, [tab.id, page]);

  useEffect(() => {
    const k = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        set({ find: true });
      }
    };
    addEventListener('keydown', k);
    return () => removeEventListener('keydown', k);
  }, []);

  // A shared incident: #/admin/incident/2026-12-24, or any word a teacher picks for a class.
  useEffect(() => {
    if (tabId !== 'incident') return;
    const code = decodeURIComponent(pageId || '').replace(/[^\w-]/g, '').slice(0, 32);
    history.replaceState(null, '', '#/admin/dashboard');
    if (code) set({ challenge: code });
  }, [tabId, pageId]);

  const link = (t, p) => `#/admin/${t}${p ? `/${p}` : ''}`;
  const open = TICKETS.length - Object.keys(s.solved).length;
  const showVsys = tab.vsys && !NO_VSYS.includes(page);
  const last = s.audit.find((a) => a.op === 'commit');

  return (
    <div class="adm">
      <header class="top">
        <a class="brand" href="#/" aria-label={tr`Palo Rules, back to the start`}><Logo /><span>Palo Rules</span></a>
        <nav class="tabs" aria-label="Main">
          {NAV.map((t) => <a key={t.id} href={link(t.id, flat(t.pages)[0]?.id)} aria-current={t.id === tab.id ? 'page' : undefined}>{t.label}</a>)}
        </nav>
        <div class="top-act">
          <Button icon={Activity} title={tr`Test traffic`} aria-label={tr`Test traffic`} onClick={() => set({ tester: s.tester ? null : {} })}><span class="hide-s">{tr`Test traffic`}</span></Button>
          <Button icon={s.incident && !s.incident.closed ? Siren : TicketIcon} aria-pressed={s.panel} title={s.incident && !s.incident.closed ? tr`Incident` : tr`Tickets`} aria-label={s.incident && !s.incident.closed ? tr`Incident` : tr`Tickets`} class={cx(s.panel && 'on', s.incident && !s.incident.closed && 'alarm')} onClick={() => set({ panel: !s.panel })}><span class="hide-s">{s.incident && !s.incident.closed ? tr`Incident` : tr`Tickets`}</span>{!(s.incident && !s.incident.closed) && <span class="cnt">{open}</span>}</Button>
          <Button icon={Download} class={cx('commit-b', n > 0 && 'hot')} onClick={() => setCommitting(true)}>Commit{n > 0 && <span class="cnt">{n}</span>}</Button>
          <Button kind="ghost" icon={Undo2} disabled={!s.undo.length} onClick={undo} aria-label={tr`Undo the last change`} title={tr`Undo the last change`} />
          <Button kind="ghost" icon={Search} onClick={() => set({ find: true })} aria-label="Global Find" title="Global Find (Ctrl K)" />
        </div>
      </header>

      <section class="ctx" aria-label="Context">
        {showVsys && <label class="vsel"><span>Virtual System</span><Select value={s.vsys} onChange={(vsys) => set({ vsys })} options={s.candidate.vsys.map((v) => ({ value: v.id, label: `${v.name} (${v.id})` }))} /></label>}
        {pages.length > 0 && <Select class="select side-s" aria-label={`${tab.label} pages`} value={page} onChange={(p) => (location.hash = link(tab.id, p))} options={pages.map((p) => ({ value: p.id, label: p.label }))} />}
        <span class="ctx-t">{tab.id === 'dashboard' ? tr`Click a machine to sit down at it. The line on the map shows your last test.` : SCHEMAS[page]?.intro || INTRO[page]}</span>
        <LangButton /><ThemeButton store="palo.theme.admin" />
        <Button kind="ghost" icon={HelpCircle} aria-label={tr`How this lab works`} title={tr`How this lab works`} onClick={() => set({ seenIntro: false })} />
      </section>

      <div class={cx('work', !tab.pages.length && 'no-side', s.panel && 'with-panel')}>
        {tab.pages.length > 0 && <Tree tab={tab} page={page} link={link} />}
        <main ref={main} class={SCHEMAS[page] ? 'flush' : ''}>
          {tab.id === 'dashboard' ? <Dashboard /> : SCHEMAS[page] ? <Collection key={page} coll={page} /> : page === 'traffic' ? <TrafficLog /> : page === 'threat' ? <ThreatLog /> : page === 'audit' ? <Audit /> : page === 'practice' ? <Practice /> : page === 'setup' ? <Setup /> : page === 'operations' ? <Operations /> : page === 'cli' ? <CommandLine /> : page === 'endpoints' ? (
            <section class="page"><h1 class="vh">Endpoints</h1><div class="card pad"><Endpoint /></div></section>
          ) : page === 'test' ? (
            <section class="page"><h1 class="vh">Traffic Test</h1><div class="card pad"><Tester /></div></section>
          ) : null}
        </main>
        {s.panel && <Sheet title={s.incident ? tr`Incident` : tr`Tickets`} onClose={() => set({ panel: false })}><Tickets onTrace={(trace) => set({ trace })} /></Sheet>}
      </div>

      <footer class="status">
        <span>admin</span><a href="#/">{tr`Change level`}</a><a href={`${import.meta.env.BASE_URL}legacy/`}>{tr`2025 version`}</a>
        <span class="grow">{tr`Last commit: `}{last ? ago(last.time) : tr`never`}</span>
        <a href={link('monitor', 'audit')}>{tr`Change log`}</a><span>{tr`Training lab, simulated traffic only`}</span>
      </footer>

      {s.tester && <div class="over-sheet"><Sheet wide title={tr`Test traffic`} onClose={() => set({ tester: null })}><TestSheet key={s.tester.how} initial={s.tester} /></Sheet></div>}
      {committing && <CommitDialog onClose={() => setCommitting(false)} />}
      {s.trace && <Dialog title={tr`What happened`} onClose={() => set({ trace: null })}><Trace r={s.trace} cfg={s.running} open={go} /></Dialog>}
      {s.find && <Find />}
      {s.challenge && <Challenge code={s.challenge} />}
      {!s.seenIntro && !s.challenge && <Intro />}
      <div class="toasts" role="status">{s.toasts.map((t) => <div class="toast" key={t.id}>{t.text}{t.action && <button type="button" class="link" onClick={() => { t.action.run(); set({ toasts: [] }); }}>{t.action.label}</button>}</div>)}</div>
    </div>
  );
}

function TestSheet({ initial }) {
  const [how, setHow] = useState(initial.how || 'seat');
  return (
    <div class="tester">
      <div><Segmented label={tr`How to test`} value={how} onChange={setHow} options={[{ value: 'seat', label: tr`Sit at a machine` }, { value: 'quick', label: tr`One session, full control` }]} /></div>
      <div style={how === 'seat' ? '' : 'display:none'}><Endpoint initial={initial.from} /></div>
      {how === 'quick' && <Tester initial={initial} />}
    </div>
  );
}

function Intro() {
  const go = (patch) => set({ seenIntro: true, ...patch }, true);
  return (
    <Dialog title={tr`You run this firewall now`} onClose={() => go({})} footer={<><Button onClick={() => go({})}>{tr`Look around first`}</Button><Button kind="primary" onClick={() => go({ panel: true, ticket: TICKETS[0].id })}>{tr`Take the first ticket`}</Button></>}>
      <div class="intro">
        <p>{tr`Northpier Logistics has one firewall split into three virtual systems. They are linked by VLAN 900, interco_vsys, so traffic from the office to the datacenter crosses two rulebases.`}</p>
        <dl>
          <div><dt>{tr`Edit`}</dt><dd>{tr`Policies, objects, interfaces, zones, routes. You are changing the candidate config.`}</dd></div>
          <div><dt>Commit</dt><dd>{tr`Nothing touches traffic until you commit. Read the warnings, some of them close tickets.`}</dd></div>
          <div><dt>{tr`Test`}</dt><dd>{tr`Sit at any machine: open a website, SSH to a server. Then see which rule decided, or where the reply got lost.`}</dd></div>
        </dl>
        <p class="muted">{tr`Click any object name in a rule to see what is inside. Ctrl K searches everything. Your work is saved in this browser, and Device, Operations resets it.`}</p>
      </div>
    </Dialog>
  );
}

/* ---------- dashboard ---------- */

function Dashboard() {
  const s = useStore();
  const drops = s.logs.filter((l) => l.action !== 'allow' || (l.end === 'aged-out' && l.recv === 0)).slice(0, 6);
  const next = TICKETS.filter((t) => !s.solved[t.id]).slice(0, 4);
  const last = s.audit.find((a) => a.op === 'commit');
  const facts = [
    ['Hostname', s.running.hostname], [tr`Virtual systems`, s.running.vsys.map((v) => v.name).join(', ')],
    ['Security rules', s.running.vsys.reduce((n, v) => n + s.running.security[v.id].length, 0)], ['NAT rules', s.running.vsys.reduce((n, v) => n + s.running.nat[v.id].length, 0)],
    [tr`Best practice`, <a class="link" href="#/admin/policies/practice">{tr`${practice(s.running).filter((f) => f.sev !== 'low').length} findings`}</a>], [tr`Last commit`, last ? ago(last.time) : tr`Factory state`],
  ];
  return (
    <section class="page">
      <h1 class="vh">{s.running.hostname}</h1>
      <div class="card"><h2>{onCall(s) ? tr`Network map, as documented before the incident` : tr`Network map`}</h2><div class="scroll-x"><Topology /></div></div>
      <div class="dash">
        <div class="card">
          <h2>{tr`Sessions that failed`}</h2>
          <ul class="mini">
            {drops.map((l) => (
              <li key={l.id}><button type="button" onClick={() => openTrace({ ...l.trace, logs: [] })}>
                <span class="mono">{l.src}</span><span class="mono">{l.dst}:{l.dport}</span><span>{l.action === 'allow' ? <span class="act warn">{l.end}</span> : <Action value={l.action} />}</span>
              </button></li>
            ))}
            {!drops.length && <li class="empty">{tr`Nothing failed recently.`}</li>}
          </ul>
        </div>
        <div class="card">
          <h2>{tr`Next tickets`}</h2>
          <ul class="mini one">
            {s.incident && !s.incident.closed && <li><button type="button" onClick={() => set({ panel: true })}><span class="act no">{s.incident.text}</span><span class="muted">{tr`now`}</span></button></li>}
            {next.map((t) => <li key={t.id}><button type="button" onClick={() => set({ panel: true, ticket: t.id })}><span>{t.title}</span><span class="muted">{t.id}</span></button></li>)}
            {!next.length && <li class="empty">{tr`All closed.`}</li>}
          </ul>
        </div>
        <div class="card">
          <h2>General Information</h2>
          <dl class="facts">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
        </div>
      </div>
    </section>
  );
}

const ago = (t) => {
  const m = Math.round((Date.now() - t) / 60000);
  return m < 1 ? tr`Just now` : m < 60 ? tr`${m} min ago` : m < 1440 ? tr`${Math.round(m / 60)} h ago` : new Date(t).toLocaleDateString(LANG);
};
const clockOf = (d) => new Date(d).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });

/* ---------- best practice ---------- */

const SEV = { high: ['red', 'High'], medium: ['amber', 'Medium'], low: ['gray', 'Low'] };
function Practice() {
  const cfg = useStore((s) => s.candidate);
  const list = useMemo(() => practice(cfg), [cfg]);
  const n = (k) => list.filter((f) => f.sev === k).length;
  return (
    <section class="page">
      <h1 class="vh">{tr`Best Practice Check`}</h1>
      <p class="bp-sum">{list.length ? <>{Object.keys(SEV).map((k) => <span key={k} class={`c-${SEV[k][0]}`}><b>{n(k)}</b> {SEV[k][1].toLowerCase()}</span>)}<span class="muted">{tr`on the candidate config, updated as you edit`}</span></> : tr`Nothing to report. An auditor would be bored here.`}</p>
      {list.length > 0 && <div class="grid-box"><div class="scroll-x"><table class="grid bp">
        <thead><tr><th>Severity</th><th>{tr`Where`}</th><th>{tr`Finding`}</th><th>{tr`Why it matters`}</th></tr></thead>
        <tbody>{list.map((f) => (
          <tr key={f.key}>
            <td data-h="Severity"><span class={`zone c-${SEV[f.sev][0]}`}>{SEV[f.sev][1]}</span></td>
            <td class="name"><button type="button" class="link" onClick={() => go(f)}>{f.name}</button>{f.vsys && <span class="muted"> {f.vsys}</span>}</td>
            <td data-h={tr`Finding`}>{f.title}</td><td data-h={tr`Why it matters`}>{f.why}</td>
          </tr>
        ))}</tbody>
      </table></div></div>}
    </section>
  );
}

/* ---------- monitor ---------- */

function TrafficLog() {
  const logs = useStore((s) => s.logs);
  const cfg = useStore((s) => s.running);
  const [q, setQ] = useState('');
  const [row, setRow] = useState(null);
  const f = useMemo(() => parseFilter(q), [q]);
  const shown = f.error ? logs : logs.filter(f.test);
  const add = (field, v) => v && setQ((x) => `${x.trim() ? `${x.trim()} and ` : ''}( ${field} eq ${/\s/.test(String(v)) ? `'${v}'` : v} )`);
  const Cell = ({ field, v, children }) => <button type="button" class="cell" title={tr`Filter: ${field} eq ${v}`} onClick={(e) => { e.stopPropagation(); add(field, v); }}>{children || v}</button>;
  return (
    <section class="page">
      <h1 class="vh">Traffic</h1>
      <div class="filter">
        <Input aria-label="Filter" class="input mono" placeholder="( addr.src in 10.10.20.0/24 ) and ( action neq allow )" value={q} onChange={setQ} bad={!!f.error} spellcheck={false} />
        {q && <Button onClick={() => setQ('')}>{tr`Clear`}</Button>}
        <Button onClick={ambient}>{tr`Generate office traffic`}</Button>
      </div>
      <div class="quick"><span class="muted">{tr`Quick filters`}</span>{[[tr`Blocked`, '( action neq allow )'], [tr`No reply`, '( session_end_reason eq aged-out ) and ( proto eq tcp )'], [tr`To the Internet`, '( zone.dst eq Untrust )'], [tr`Between vsys`, '( zone eq Interco_Vsys )']].map(([l, v]) => <button type="button" key={l} aria-pressed={q === v} onClick={() => setQ(q === v ? '' : v)}>{l}</button>)}</div>
      {f.error && <p class="act no">{f.error}{tr`. Fields: `}{FILTER_FIELDS.join(', ')}.</p>}
      <div class="grid-box">
        <div class="scroll-x">
          <table class="grid log">
            <thead><tr><th>Time</th><th>Vsys</th><th>From zone</th><th>To zone</th><th>Source</th><th class="low">User</th><th>Destination</th><th>Port</th><th>Application</th><th>Action</th><th>Rule</th><th>End reason</th><th class="num low">Received</th></tr></thead>
            <tbody>{shown.slice(0, 200).map((l) => (
              <tr key={l.id}>
                <td class="name"><button type="button" class="link mono" onClick={() => setRow(l)}>{clockOf(l.time)}</button></td>
                <td data-h="Vsys"><Cell field="vsys" v={l.vsys} /></td>
                <td data-h="From zone"><Cell field="zone.src" v={l.from}><Zone name={l.from} color={zoneColor(cfg, l.vsys, l.from)} /></Cell></td>
                <td data-h="To zone"><Cell field="zone.dst" v={l.to}><Zone name={l.to} color={zoneColor(cfg, l.vsys, l.to)} /></Cell></td>
                <td data-h="Source" class="mono"><Cell field="addr.src" v={l.src} /></td>
                <td data-h="User" class="low"><Cell field="user.src" v={l.user} /></td>
                <td data-h="Destination" class="mono"><Cell field="addr.dst" v={l.dst} /></td>
                <td data-h="Port" class="mono"><Cell field="port.dst" v={l.dport} /></td>
                <td data-h="Application"><Cell field="app" v={l.app} /></td>
                <td data-h="Action"><Cell field="action" v={l.action}><Action value={l.action} /></Cell></td>
                <td data-h="Rule"><Cell field="rule" v={l.rule} /></td>
                <td data-h="End reason"><Cell field="session_end_reason" v={l.end}><span class={l.end === 'aged-out' && !l.recv ? 'act warn' : ''}>{l.end}</span></Cell></td>
                <td class="num low">{l.recv ? `${l.recv.toLocaleString('en')} B` : '0'}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        {!shown.length && <p class="empty">{tr`No log entry matches. Drops by interzone-default only show up if that rule logs.`}</p>}
      </div>
      {row && <LogDetail l={row} cfg={cfg} onClose={() => setRow(null)} />}
    </section>
  );
}

function LogDetail({ l, cfg, onClose }) {
  const facts = [
    ['Session end reason', l.end], ['Rule', l.rule], ['Application', l.app], ['Type', l.type], ['Source', `${l.src}:${l.sport}`], ['Destination', `${l.dst}:${l.dport}`], ['NAT source', l.natSrc || 'none'], ['NAT destination', l.natDst || 'none'],
    ['NAT rule', l.natRule || 'none'], ['Source user', l.user || 'unknown'], ['Ingress interface', l.ingress], ['Egress interface', l.egress || 'none'], ['Bytes sent', l.sent], ['Bytes received', l.recv], ['URL category', l.url || 'none'], ['Decrypted', l.decrypted ? 'yes' : 'no'],
  ];
  return (
    <Dialog title={`${l.vsys}, session ${l.id}`} onClose={onClose}>
      <dl class="facts two">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      <h3 class="gap">{tr`The whole trip`}</h3>
      <Trip r={l.trace} cfg={cfg} />
    </Dialog>
  );
}

function ThreatLog() {
  const list = useStore((s) => s.threats);
  return (
    <section class="page">
      <h1 class="vh">Threat</h1>
      <div class="grid-box">
        <div class="scroll-x"><table class="grid log">
          <thead><tr><th>Time</th><th>Type</th><th>Name</th><th>Severity</th><th>Action</th><th>Source</th><th>Destination</th><th>Application</th><th>Rule</th><th>Vsys</th></tr></thead>
          <tbody>{list.map((t, i) => <tr key={i}><td class="name mono">{clockOf(t.time)}</td><td data-h="Type">{t.type}</td><td data-h="Name">{t.name}</td><td data-h="Severity">{t.severity}</td><td data-h="Action"><Action value={t.action} /></td><td data-h="Source" class="mono">{t.src}</td><td data-h="Destination" class="mono">{t.dst}</td><td data-h="Application">{t.app}</td><td data-h="Rule">{t.rule}</td><td data-h="Vsys">{t.vsys}</td></tr>)}</tbody>
        </table></div>
        {!list.length && <p class="empty">{tr`No threat seen. Attach a security profile to an allow rule, then send the EICAR test file with Test traffic.`}</p>}
      </div>
    </section>
  );
}

function Audit() {
  const list = useStore((s) => s.audit);
  return (
    <section class="page">
      <h1 class="vh">Configuration</h1>
      <div class="grid-box">
        <table class="grid log"><thead><tr><th>Time</th><th>{tr`Kind`}</th><th>{tr`Change`}</th></tr></thead>
          <tbody>{list.map((a, i) => <tr key={i}><td class="name">{ago(a.time)}</td><td data-h={tr`Kind`}>{a.op}</td><td data-h={tr`Change`}>{a.what}</td></tr>)}</tbody></table>
        {!list.length && <p class="empty">{tr`You have not changed anything yet.`}</p>}
      </div>
    </section>
  );
}

/* ---------- device ---------- */

function Setup() {
  const cfg = useStore((s) => s.candidate);
  const [h, setH] = useState(cfg.hostname);
  const ok = /^[A-Za-z0-9][A-Za-z0-9-]{0,30}$/.test(h);
  return (
    <section class="page">
      <h1 class="vh">Setup</h1>
      <div class="card pad narrow">
        <Field label="Hostname" error={!ok && tr`Letters, digits and dashes, 31 characters at most`}><Input value={h} onChange={setH} bad={!ok} /></Field>
        <div><Button disabled={!ok || h === cfg.hostname} onClick={() => edit(`Hostname set to ${h}`, (c) => { c.hostname = h; })}>Save</Button></div>
      </div>
    </section>
  );
}

function Operations() {
  const s = useStore();
  const [name, setName] = useState('');
  const [sure, setSure] = useState(false);
  const file = useRef();
  const dirty = changes().length > 0;
  const down = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify({ app: 'palo-rules', config: s.candidate, lab: s.lab }, null, 2)], { type: 'application/json' }));
    Object.assign(document.createElement('a'), { href: url, download: `${s.candidate.hostname}.json` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const upload = async (e) => {
    try {
      const j = JSON.parse(await e.currentTarget.files[0].text());
      if (j.app !== 'palo-rules' || !j.config?.security?.vsys1 || !Array.isArray(j.lab?.hosts)) throw 0;
      loadConfig(j.config, 'Imported a file');
      set({ lab: j.lab }, true);
      toast(tr`File loaded in the candidate config. Commit to use it.`);
    } catch {
      toast(tr`This file is not a Palo Rules export.`);
    }
  };
  return (
    <section class="page">
      <h1 class="vh">Operations</h1>
      <div class="ops">
        <div class="card pad">
          <h2>Snapshots</h2>
          <form class="inline" onSubmit={(e) => { e.preventDefault(); if (name.trim()) { saveSnapshot(name.trim()); setName(''); toast(tr`Snapshot saved.`); } }}>
            <Input aria-label={tr`Snapshot name`} placeholder="before-the-migration" value={name} onChange={setName} /><Button icon={Save} type="submit" disabled={!name.trim()}>Save</Button>
          </form>
          <ul class="mini one">{s.snapshots.map((x) => <li key={x.name}><button type="button" onClick={() => { loadConfig(x.config, `Loaded snapshot ${x.name}`); toast(tr`${x.name} loaded in the candidate config.`); }}><span>{x.name}</span><span class="muted">{ago(x.time)}{tr`, load`}</span></button></li>)}</ul>
        </div>
        <div class="card pad">
          <h2>{tr`Files`}</h2>
          <p class="muted">{tr`The export holds the config and the lab hosts.`}</p>
          <div class="inline"><Button icon={Download} onClick={down}>{tr`Export`}</Button><Button icon={Upload} onClick={() => file.current.click()}>{tr`Import`}</Button><input ref={file} type="file" accept="application/json" hidden onChange={upload} /></div>
        </div>
        <div class="card pad">
          <h2>{tr`Start over`}</h2>
          <p class="muted">{tr`Going back to the running config drops what you have not committed. Resetting the lab also reopens all tickets.`}</p>
          <div class="inline"><Button icon={RotateCcw} disabled={!dirty} onClick={revert}>{tr`Revert to running`}</Button>
            {sure ? <Button kind="danger" onClick={() => { resetLab(); setSure(false); }}>{tr`Yes, reset everything`}</Button> : <Button kind="danger" onClick={() => setSure(true)}>{tr`Reset the lab`}</Button>}</div>
        </div>
        <div class="card pad">
          <h2>{tr`Other versions`}</h2>
          <div class="inline"><a class="btn" href="#/"><LogOut size={16} />{tr`Change level`}</a><a class="btn" href={`${import.meta.env.BASE_URL}legacy/`}>{tr`Open the 2025 version`}</a></div>
        </div>
      </div>
    </section>
  );
}

