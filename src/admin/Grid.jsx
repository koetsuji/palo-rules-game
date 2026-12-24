import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { PlusCircle, MinusCircle, Copy, CheckCircle2, Ban, GripVertical, Lock, Search, ArrowRight, X, ShieldCheck } from 'lucide-react';
import { Action, Button, CheckBox, Dialog, Field, Select, cx } from '../ui/kit.jsx';
import { SCHEMAS } from './schema.jsx';
import { Editor } from './Editor.jsx';
import { edit, editLab, set, toast, undo, useStore } from '../store.js';
import { clone, references, uid } from '../engine/config.js';
import { tr } from '../i18n.js';

const keyOf = (o) => o.id || `${o.vsys || o.loc || ''}/${o.name}`;

export function Collection({ coll }) {
  const s = SCHEMAS[coll];
  const cfg = useStore((x) => x.candidate);
  const running = useStore((x) => x.running);
  const lab = useStore((x) => x.lab);
  const vsys = useStore((x) => x.vsys);
  const hits = useStore((x) => x.hits);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState([]);
  const [ed, setEd] = useState(null);
  const focus = useStore((x) => x.focus);
  const ctx = { cfg, lab, vsys, hits, open: (c, item) => setEd({ coll: c, item }) };
  const [over, setOver] = useState(null);
  const [drag, setDrag] = useState(null);
  const [def, setDef] = useState(null);
  const [unused, setUnused] = useState(false);
  const [kind, setKind] = useState('ethernet');
  const [slim, setSlim] = useState(false); // low priority columns step aside when space is short
  const wide = useRef();
  useLayoutEffect(() => {
    const f = () => setSlim(wide.current.clientWidth < 1060);
    f();
    const ro = new ResizeObserver(f);
    ro.observe(wide.current);
    return () => ro.disconnect();
  }, []);
  const rule = s.scope === 'rule';

  useEffect(() => { setSel([]); setQ(''); }, [coll, vsys]);

  const rows = useMemo(() => {
    let l = s.scope === 'lab' ? lab[coll] : rule ? cfg[coll][vsys] : cfg[coll];
    if (s.scope === 'object') l = l.filter((o) => o.loc === 'shared' || o.loc === vsys);
    if (s.scope === 'vsys') l = l.filter((o) => o.vsys === vsys);
    if (coll === 'interfaces') l = l.filter((o) => (o.vsys === vsys || !o.vsys) && o.name.startsWith(kind));
    if (s.sort) l = s.sort(l);
    return [...l, ...(s.extra ? s.extra(ctx) : [])];
  }, [cfg, lab, vsys, coll, kind]);
  const shown = q ? rows.filter((r) => JSON.stringify(r).toLowerCase().includes(q.toLowerCase())) : rows;

  const before = useMemo(() => {
    const l = s.scope === 'lab' ? null : rule ? running[coll][vsys] : running[coll];
    return l && new Map(l.map((o) => [keyOf(o), JSON.stringify(o)]));
  }, [running, coll, vsys]);
  const pending = (o) => before && !o.locked && before.get(keyOf(o)) !== JSON.stringify(o);

  const mutate = (label, fn) => (s.scope === 'lab' ? editLab : edit)(label, (root) => {
    if (rule) root[coll][vsys] = fn(root[coll][vsys]);
    else root[coll] = fn(root[coll]);
  });
  const chosen = rows.filter((r) => sel.includes(keyOf(r)));
  const names = chosen.map((c) => c.name).join(', ');

  const remove = () => {
    if (!rule && s.scope !== 'lab') {
      for (const o of chosen) {
        const used = references(cfg, coll, o);
        if (used.length) return toast(tr`${o.name} is still used by ${used.slice(0, 2).join(tr` and `)}${used.length > 2 ? tr` and ${used.length - 2} more` : ''}.`);
      }
    }
    if (coll === 'interfaces' && chosen.some((o) => /^ethernet1\/\d+$/.test(o.name))) return toast(tr`Physical ports cannot be deleted.`);
    mutate(`Deleted ${names}`, (l) => l.filter((o) => !sel.includes(keyOf(o))));
    if (s.scope !== 'lab') toast(tr`Deleted ${names}.`, { label: tr`Undo`, run: undo });
    setSel([]);
  };
  const copy = () => {
    const made = chosen.map((o) => {
      let name = `${o.name}-1`;
      for (let n = 2; rows.some((r) => r.name === name); n++) name = `${o.name}-${n}`;
      return { ...clone(o), name, ...(o.id ? { id: uid('c') } : {}) };
    });
    mutate(`Cloned ${names}`, (l) => {
      const at = l.findIndex((o) => keyOf(o) === sel[sel.length - 1]);
      return [...l.slice(0, at + 1), ...made, ...l.slice(at + 1)];
    });
    setSel(made.map(keyOf));
  };
  const able = (on) => mutate(`${on ? 'Enabled' : 'Disabled'} ${names}`, (l) => l.map((o) => (sel.includes(keyOf(o)) ? { ...o, disabled: !on } : o)));
  const move = (to) => mutate(`Moved ${names}`, (l) => {
    const inSel = (o) => sel.includes(keyOf(o));
    const moving = l.filter(inSel);
    const rest = l.filter((o) => !inSel(o));
    const first = l.findIndex(inSel);
    const at = { top: 0, bottom: rest.length, up: Math.max(0, first - 1), down: Math.min(rest.length, first + 1) }[to];
    return [...rest.slice(0, at), ...moving, ...rest.slice(at)];
  });
  const drop = (target) => {
    if (drag && drag !== target) {
      const moved = rows.find((r) => keyOf(r) === drag);
      mutate(`Moved ${moved.name}`, (l) => {
        const from = l.findIndex((o) => keyOf(o) === drag);
        const to = l.findIndex((o) => keyOf(o) === target);
        const n = [...l];
        const [x] = n.splice(from, 1);
        n.splice(to, 0, x);
        return n;
      });
    }
    setDrag(null);
    setOver(null);
  };
  const flip = (k) => setSel((x) => (x.includes(k) ? x.filter((y) => y !== k) : [...x, k]));
  const none = !chosen.length;

  const cols = slim ? s.columns.filter((c) => !c.low) : s.columns;
  const groups = cols.some((c) => c.g);
  const heads = cols.reduce((l, c) => {
    const last = l[l.length - 1];
    if (c.g && last?.g === c.g) last.cols.push(c);
    else l.push({ g: c.g, cols: [c] });
    return l;
  }, []);
  const span = groups ? 2 : 1;
  const total = rows.length;
  // arriving from a trace, the search or a finding: scroll to the row and flash it
  const flash = focus?.page === coll ? focus.name : null;
  useEffect(() => {
    if (!flash) return;
    if (coll === 'interfaces') setKind(flash.replace(/[\d./]+$/, '') || 'ethernet');
    setTimeout(() => wide.current?.querySelector('tr.flash')?.scrollIntoView({ block: 'center' }), 60);
  }, [focus]);
  const free = shown.filter((o) => !o.locked).map(keyOf);
  const all = free.length > 0 && free.every((k) => sel.includes(k));
  const press = (e, k) => !e.target.closest('button, input, a') && !String(getSelection()) && !s.fixed && flip(k);

  return (
    <section class="page list">
      <h1 class="vh">{s.title}</h1>
      {coll === 'interfaces' && (
        <div class="tabs sub" role="tablist" aria-label="Interface type">{[['ethernet', 'Ethernet'], ['loopback', 'Loopback'], ['tunnel', 'Tunnel']].map(([id, l]) => <button type="button" role="tab" key={id} aria-selected={kind === id} onClick={() => { setKind(id); setSel([]); }}>{l}</button>)}</div>
      )}
      <div class="find">
        <Search size={15} />
        <input type="search" aria-label={`Search ${s.title}`} value={q} onInput={(e) => setQ(e.currentTarget.value)} spellcheck={false} />
        <span>{shown.length} / {total}</span>
        <ArrowRight size={15} />
        <button type="button" aria-label="Clear the search" onClick={() => setQ('')}><X size={15} /></button>
      </div>
      <div class="grid-box" ref={wide}>
        <div class="scroll-x">
          <table class={cx('grid', rule && 'rules')}>
            <thead>
              <tr>
                {!s.fixed && <th class="c-check" rowSpan={span}><input type="checkbox" aria-label="Select all" checked={all} onChange={() => setSel(all ? [] : free)} /></th>}
                {rule && <th class="num c-n" rowSpan={span}><span class="vh">Position</span></th>}
                <th rowSpan={span}>Name</th>
                {heads.map((h) => (h.g ? <th key={h.g} colSpan={h.cols.length} class="grp">{h.g}</th> : <th key={h.cols[0].h} rowSpan={span} class={cx(h.cols[0].num && 'num', h.cols[0].stick && 'stick')}>{h.cols[0].h}</th>))}
              </tr>
              {groups && <tr>{cols.filter((c) => c.g).map((c) => <th key={c.g + c.h}>{c.h}</th>)}</tr>}
            </thead>
            <tbody>
              {shown.map((o, i) => {
                const k = keyOf(o);
                const never = rule && unused && !o.disabled && !hits[`${vsys}/${o.id}`];
                return (
                  <tr key={k} class={cx(o.disabled && 'off', sel.includes(k) && 'sel', over === k && 'over', never && 'never', flash === o.name && 'flash')} onClick={(e) => !o.locked && press(e, k)}
                    draggable={rule && !q} onDragStart={(e) => { setDrag(k); e.dataTransfer.effectAllowed = 'move'; }} onDragOver={(e) => { if (rule && drag) { e.preventDefault(); setOver(k); } }} onDrop={() => drop(k)} onDragEnd={() => { setDrag(null); setOver(null); }}>
                    {!s.fixed && <td class="c-check">{o.locked ? <Lock size={13} /> : <input type="checkbox" aria-label={`Select ${o.name}`} checked={sel.includes(k)} onChange={() => flip(k)} />}</td>}
                    {rule && <td class="num c-n"><span class="grip"><GripVertical size={13} />{i + 1}</span></td>}
                    <td class="name" style={s.indent?.(o) ? 'padding-left:28px' : ''}>
                      {o.locked ? <span>{o.name}</span> : <button type="button" class="link" title={o.desc || ''} onClick={() => setEd({ item: o })}>{o.name}</button>}
                      {pending(o) && <span class="pend" title={tr`Not committed yet`} />}
                    </td>
                    {cols.map((c) => <td key={(c.g || '') + c.h} data-h={c.g && !/ /.test(c.h) ? `${c.g} ${c.h.toLowerCase()}` : c.h} class={cx(c.num && 'num', c.stick && 'stick')}>{c.cell(o, ctx)}</td>)}
                  </tr>
                );
              })}
              {coll === 'security' && !q && ['intra', 'inter'].map((k) => {
                const d = cfg.defaultRules[vsys][k];
                const nm = k === 'intra' ? 'intrazone-default' : 'interzone-default';
                const was = running.defaultRules[vsys][k];
                const val = (c) => {
                  if (c.h === 'Action') return <Action value={d.action || (k === 'intra' ? 'allow' : 'deny')} />;
                  if (c.h === 'Options') return <span class="muted">{d.logEnd ? 'logs' : 'none'}</span>;
                  if (c.h === 'Hit Count') return hits[`${vsys}/${nm}`]?.n || <span class="muted">0</span>;
                  if (c.h === 'Type') return k === 'intra' ? 'intrazone' : 'interzone';
                  if (c.h === 'Tags' || c.h === 'Profile') return <span class="muted">none</span>;
                  if (c.g === 'Destination' && c.h === 'Zone' && k === 'intra') return <span class="muted">(intrazone)</span>;
                  return <span class="muted">any</span>;
                };
                return (
                  <tr key={k} class={cx('default', flash === nm && 'flash')}>
                    <td class="c-check"><Lock size={13} /></td><td class="num c-n">{total + (k === 'intra' ? 1 : 2)}</td>
                    <td class="name"><button type="button" class="link" onClick={() => setDef(k)}>{nm}</button>{JSON.stringify(d) !== JSON.stringify(was) && <span class="pend" title={tr`Not committed yet`} />}</td>
                    {cols.map((c) => <td key={(c.g || '') + c.h} data-h={c.g ? `${c.g} ${c.h.toLowerCase()}` : c.h} class={cx(c.num && 'num', c.stick && 'stick')}>{val(c)}</td>)}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {!shown.length && <p class="empty">{q ? tr`Nothing in ${s.title} matches "${q}".` : tr`No ${s.singular} yet. ${rule && coll === 'nat' ? tr`Without NAT rules, addresses are never changed.` : ''}`}</p>}
      </div>
      {!s.fixed && (
        <footer class="bar">
          <Button size="sm" kind="ghost add" icon={PlusCircle} onClick={() => setEd({})}>{s.addLabel || 'Add'}</Button>
          <Button size="sm" kind="ghost del" icon={MinusCircle} disabled={none} onClick={remove}>Delete</Button>
          {coll !== 'interfaces' && <Button size="sm" kind="ghost" icon={Copy} disabled={none} onClick={copy}>Clone</Button>}
          {rule && <>
            <Button size="sm" kind="ghost" icon={CheckCircle2} disabled={none} onClick={() => able(true)}>Enable</Button>
            <Button size="sm" kind="ghost" icon={Ban} disabled={none} onClick={() => able(false)}>Disable</Button>
            <select class="move" aria-label="Move" disabled={none} value="" onChange={(e) => { move(e.currentTarget.value); e.currentTarget.value = ''; }}>
              <option value="" disabled>Move</option><option value="top">Move Top</option><option value="up">Move Up</option><option value="down">Move Down</option><option value="bottom">Move Bottom</option>
            </select>
            <CheckBox label="Highlight Unused Rules" value={unused} onChange={setUnused} />
            {coll === 'security' && <Button size="sm" kind="ghost" icon={ShieldCheck} onClick={() => set({ tester: { how: 'quick', cfg: 'candidate' } })}>Test Policy Match</Button>}
          </>}
        </footer>
      )}
      {ed && <Editor key={`${ed.coll || coll}-${ed.item?.name || ''}`} coll={ed.coll || coll} vsys={vsys} item={ed.item} onClose={() => setEd(null)} />}
      {def && <DefaultRule which={def} vsys={vsys} onClose={() => setDef(null)} />}
    </section>
  );
}

function DefaultRule({ which, vsys, onClose }) {
  const cur = useStore((x) => x.candidate.defaultRules[vsys][which]);
  const [o, setO] = useState({ action: which === 'intra' ? 'allow' : 'deny', ...cur });
  const name = which === 'intra' ? 'intrazone-default' : 'interzone-default';
  const save = () => {
    edit(`Overrode ${name} in ${vsys}`, (c) => {
      c.defaultRules[vsys][which] = o;
    });
    onClose();
  };
  return (
    <Dialog small title={name} onClose={onClose} footer={<><Button kind="primary" onClick={save}>OK</Button><Button onClick={onClose}>Cancel</Button></>}>
      <div class="form">
        <p class="full muted">{which === 'intra' ? tr`Applies when no rule matched and both sides are in the same zone.` : tr`Applies when no rule matched and the traffic goes from one zone to another.`}</p>
        <Field label="Action" full><Select value={o.action} onChange={(action) => setO({ ...o, action })} options={['allow', 'deny', 'drop']} /></Field>
        <div class="full"><CheckBox label="Log at session end" value={o.logEnd} onChange={(logEnd) => setO({ ...o, logEnd })} /></div>
      </div>
    </Dialog>
  );
}
