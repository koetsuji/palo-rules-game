import { useMemo, useState } from 'preact/hooks';
import { Plus, Trash2 } from 'lucide-react';
import { Button, CheckBox, Dialog, Field, Input, Members, Segmented, Select, Tabs, cx } from '../ui/kit.jsx';
import { SCHEMAS, COLORS, URL_ACTIONS, fibRows, opt } from './schema.jsx';
import { edit, editLab, useStore } from '../store.js';
import { clone, rename } from '../engine/config.js';
import { APPS } from '../engine/apps.js';
import { tr } from '../i18n.js';

const read = (o, path) => path.split('.').reduce((x, k) => x?.[k], o);
const write = (o, path, v) => {
  const n = clone(o);
  const ks = path.split('.');
  const last = ks.pop();
  let t = n;
  ks.forEach((k) => (t = t[k] ??= {}));
  t[last] = v;
  return n;
};

const listOf = (s, cfg, lab, vsys) => (s.scope === 'lab' ? lab[s.coll] : s.scope === 'rule' ? cfg[s.coll][vsys] : cfg[s.coll]);
const sameSpot = (s, a, b) => (s.scope === 'object' ? a.loc === b.loc : s.scope === 'vsys' ? a.vsys === b.vsys : true);

export function Editor({ coll, item, preset, vsys, onClose, onSaved }) {
  const s = SCHEMAS[coll];
  const cfg = useStore((x) => x.candidate);
  const lab = useStore((x) => x.lab);
  const isNew = !item;
  const ctx = useMemo(() => ({ cfg, lab, vsys, isNew, item }), [cfg, lab, vsys, isNew, item]);
  const [o, setO] = useState(() => clone(item || { name: '', ...(s.scope === 'object' ? { loc: 'shared' } : {}), ...s.make(ctx), ...preset }));
  const [tab, setTab] = useState(s.tabs[0].id);
  const [tried, setTried] = useState(false);
  const [nested, setNested] = useState(null);

  const errors = useMemo(() => {
    const e = { ...s.check(o, ctx) };
    const final = s.fix ? s.fix(o) : o;
    if (s.coll !== 'interfaces' || o.parent === 'other') {
      if (!final.name?.trim()) e.name = tr`Give it a name`;
      else if (!/^[\w][\w .\-/]*$/.test(final.name)) e.name = tr`Letters, digits, spaces, dots, dashes and underscores only`;
      else if (['any', 'application-default', 'none'].includes(final.name)) e.name = tr`This word is reserved`;
    }
    if (listOf(s, cfg, lab, vsys).some((x) => x.name === final.name && sameSpot(s, x, final) && (isNew || x.name !== item.name || !sameSpot(s, x, item)))) e.name = tr`This name is taken`;
    return Object.fromEntries(Object.entries(e).filter(([, v]) => v));
  }, [o, ctx]);

  const save = () => {
    setTried(true);
    const bad = Object.keys(errors);
    if (bad.length) {
      const t = s.tabs.find((x) => x.fields.some((f) => bad.includes(f.k)));
      if (t) setTab(t.id);
      return;
    }
    const final = s.fix ? s.fix(o) : o;
    const label = `${isNew ? 'Added' : tr`Edited`} ${s.singular} ${final.name}`;
    const put = (root) => {
      const list = s.scope === 'rule' ? root[s.coll][vsys] : root[s.coll];
      if (isNew) list.push(final);
      else {
        const i = list.findIndex((x) => (item.id ? x.id === item.id : x.name === item.name && sameSpot(s, x, item)));
        if (s.scope !== 'lab' && item.name !== final.name) rename(root, s.coll, item, final.name);
        list[i] = final;
      }
    };
    (s.scope === 'lab' ? editLab : edit)(label, put);
    onSaved?.(final);
    onClose();
  };

  const show = (f) => !f.when || f.when(o, ctx);
  const current = s.tabs.find((t) => t.id === tab);
  const warn = s.warn?.(o, ctx);

  return (
    <>
      <Dialog
        title={isNew ? `New ${s.singular}` : `${s.singular[0].toUpperCase()}${s.singular.slice(1)}: ${item.name}`}
        onClose={onClose}
        fixed={s.scope === 'rule' && s.tabs.length > 1 ? 'fixed wide' : s.tabs.length > 1 ? 'fixed' : 'roomy'}
        tabs={s.tabs.length > 1 && <Tabs value={tab} onChange={setTab} items={s.tabs.map((t) => ({ id: t.id, label: tried && t.fields.some((f) => errors[f.k]) ? `${t.label} (check)` : t.label }))} />}
        footer={<>
          {tried && Object.keys(errors).length > 0 && <span class="act no grow">{Object.values(errors)[0]}</span>}
          <Button kind="primary" onClick={save}>OK</Button>
          <Button onClick={onClose}>Cancel</Button>
        </>}
      >
        <form class={cx('form', current.fields.filter(show).filter((f) => f.type === 'members' && !f.single && !f.full).length > 2 && 'three')} onSubmit={(e) => { e.preventDefault(); save(); }}>
          {current.fields.filter(show).map((f) => (
            <FormField key={f.k} f={f} o={o} ctx={ctx} error={tried && errors[f.k]} set={(v) => setO((x) => write(x, f.k, v))} nest={(c, p, done) => setNested({ coll: c, preset: p, done })} />
          ))}
          {warn && <div class="note c-amber full">{warn}</div>}
          <button type="submit" class="vh" tabIndex={-1} aria-hidden="true" />
        </form>
      </Dialog>
      {nested && (
        <Editor coll={nested.coll} vsys={o.vsys || vsys} preset={nested.preset} onClose={() => setNested(null)} onSaved={(x) => nested.done(x.name)} />
      )}
    </>
  );
}

function FormField({ f, o, ctx, error, set, nest }) {
  const v = read(o, f.k);
  const wrap = (el) => <Field label={f.label} hint={f.hint} error={error} full={f.full}>{el}</Field>;
  const box = (el) => <div class={cx('field', f.full && 'full')}>{el}{error && <span class="err">{error}</span>}</div>;
  switch (f.type) {
    case 'text': return wrap(<Input aria-label={f.label} value={v} onChange={set} bad={!!error} spellcheck={false} autocomplete="off" />);
    case 'time': return wrap(<Input aria-label={f.label} type="time" value={v} onChange={set} bad={!!error} />);
    case 'csv': return wrap(<Input aria-label={f.label} value={(v || []).join(', ')} onChange={(x) => set(x.split(',').map((s) => s.trim()).filter(Boolean))} bad={!!error} />);
    case 'select': return wrap(<Select aria-label={f.label} value={v} onChange={set} options={f.options(ctx, o)} />);
    case 'check': return box(<CheckBox label={f.label} value={v} onChange={set} />);
    case 'seg': return box(<><span class="lab">{f.label}</span><div><Segmented label={f.label} value={v} onChange={set} options={f.options(ctx)} /></div></>);
    case 'checks': return box(<><span class="lab">{f.label}</span><div class="checks">{f.options(ctx).map((x) => <CheckBox key={x} label={x} value={(v || []).includes(x)} onChange={(on) => set(on ? [...(v || []), x] : v.filter((y) => y !== x))} />)}</div></>);
    case 'color': return box(<><span class="lab">{f.label}</span><div class="swatches">{COLORS.map((c) => <button type="button" key={c} class={`c-${c}`} aria-label={c} aria-pressed={v === c} onClick={() => set(c)} />)}</div></>);
    case 'members': return (
      <div class={cx('field', f.full && 'full')}>
        <Members label={f.label} hint={f.hint} value={v} onChange={set} any={f.any} strict={f.strict} single={f.single} placeholder={f.placeholder} literal={f.literal} options={f.options(ctx, o)}
          onCreate={f.create && ((q, add) => nest(f.create, f.create === 'addresses' && f.literal?.(q) ? { value: q } : { name: q }, add))} />
        {error && <span class="err">{error}</span>}
      </div>
    );
    case 'routes': return box(<Routes v={v} set={set} cfg={ctx.cfg} self={o.name} />);
    case 'urlmap': return box(<UrlMap v={v} set={set} cats={opt.urls(ctx)} />);
    case 'fib': return box(<Fib cfg={ctx.cfg} name={ctx.item?.name || o.name} />);
    case 'listeners': return box(<Listeners v={v} set={set} />);
    default: return null;
  }
}

// An action per category. "Everything to block" plus a few allows is the other way to build an allow-list.
function UrlMap({ v = {}, set, cats }) {
  return (
    <div class="rows">
      <div class="inline"><span class="lab">Set all to</span>{URL_ACTIONS.map((a) => <Button size="sm" key={a} onClick={() => set(Object.fromEntries(cats.map((c) => [c.value, a])))}>{a}</Button>)}</div>
      <div class="urlmap">{cats.map((c) => (
        <label key={c.value}><span>{c.value}{c.note !== 'built in' && <small class="muted">{c.note}</small>}</span>
          <Select value={v[c.value] || 'allow'} onChange={(a) => set({ ...v, [c.value]: a })} options={URL_ACTIONS} /></label>
      ))}</div>
    </div>
  );
}

function Routes({ v, set, cfg, self }) {
  const up = (i, patch) => set(v.map((r, k) => (k === i ? { ...r, ...patch } : r)));
  return (
    <div class="rows">
      <span class="lab">Static routes</span>
      {v.map((r, i) => (
        <div class="row-route" key={i}>
          <Input aria-label="Route name" placeholder="name" value={r.name} onChange={(x) => up(i, { name: x })} />
          <Input aria-label="Destination" placeholder="10.30.130.0/24" class="input mono" value={r.dest} onChange={(x) => up(i, { dest: x })} />
          <Select aria-label="Next hop type" value={r.nhType} onChange={(x) => up(i, { nhType: x, nextHop: '' })} options={[{ value: 'ip', label: 'IP address' }, { value: 'next-vr', label: 'Next VR' }, { value: 'discard', label: 'Discard' }]} />
          {r.nhType === 'next-vr'
            ? <Select aria-label="Next virtual router" value={r.nextHop} onChange={(x) => up(i, { nextHop: x })} options={[{ value: '', label: tr`Pick one` }, ...cfg.vrs.filter((x) => x.name !== self).map((x) => x.name)]} />
            : <Input aria-label="Next hop" placeholder="10.255.0.3" class="input mono" disabled={r.nhType === 'discard'} value={r.nextHop} onChange={(x) => up(i, { nextHop: x })} />}
          <Button kind="ghost" icon={Trash2} aria-label={`Delete route ${r.name}`} onClick={() => set(v.filter((_, k) => k !== i))} />
        </div>
      ))}
      <div><Button size="sm" icon={Plus} onClick={() => set([...v, { name: '', dest: '', nhType: 'ip', nextHop: '', iface: '', metric: 10 }])}>Add route</Button></div>
    </div>
  );
}

function Fib({ cfg, name }) {
  const rows = fibRows(cfg, name);
  return (
    <div class="rows">
      <p class="muted">{tr`What this router would use now. The longest match wins.`}</p>
      <div class="scroll-x">
        <table class="grid plain">
          <thead><tr><th>Destination</th><th>Next hop</th><th>Interface</th><th>Type</th></tr></thead>
          <tbody>{rows.map((r, i) => (
            <tr key={i}><td class="mono">{r.dest}</td><td class="mono">{r.nhType === 'discard' ? 'discard' : r.nextHop || 'direct'}</td><td>{r.iface?.name || ''}</td><td>{r.kind}{!r.active && <span class="act no">{tr` inactive`}</span>}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  );
}

function Listeners({ v, set }) {
  const up = (i, patch) => set(v.map((r, k) => (k === i ? { ...r, ...patch } : r)));
  return (
    <div class="rows">
      <span class="lab">{tr`Listens on`}</span>
      {v.map((r, i) => (
        <div class="row-listen" key={i}>
          <Select aria-label="Application" value={r.app} onChange={(x) => { const [proto, port] = (APPS.find((a) => a.name === x)?.ports[0] || 'tcp/8443').split('/'); up(i, { app: x, proto, port: Number(port) }); }} options={[...new Set([...APPS.map((a) => a.name), r.app])]} />
          <Select aria-label="Protocol" value={r.proto} onChange={(x) => up(i, { proto: x })} options={['tcp', 'udp']} />
          <Input aria-label="Port" type="number" value={r.port} onChange={(x) => up(i, { port: Number(x) })} />
          <Button kind="ghost" icon={Trash2} aria-label="Remove" onClick={() => set(v.filter((_, k) => k !== i))} />
        </div>
      ))}
      <div><Button size="sm" icon={Plus} onClick={() => set([...v, { app: 'ssl', proto: 'tcp', port: 443 }])}>{tr`Add a port`}</Button></div>
    </div>
  );
}
