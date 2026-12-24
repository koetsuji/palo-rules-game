import { useState } from 'preact/hooks';
import { Check, X, Minus, Laptop, Server, Globe, Printer, Smartphone, Undo2 } from 'lucide-react';
import { Zone, cx } from './kit.jsx';
import { tr } from '../i18n.js';

export const HostIcon = ({ host, size = 16 }) => {
  const I = !host ? Server : host.internet ? Globe : { pc: Laptop, phone: Smartphone, printer: Printer }[host.kind] || Server;
  return <I size={size} />;
};

const VERDICT = {
  allowed: ['ok', tr`Traffic passes`], denied: ['no', tr`Blocked by policy`], threat: ['no', tr`Stopped by content inspection`], reset: ['warn', tr`Refused by the server`], failed: ['no', tr`Does not work`],
};

export function Verdict({ r }) {
  const [k, t] = VERDICT[r.status] || VERDICT.failed;
  const I = k === 'ok' ? Check : k === 'warn' ? Minus : X;
  return (
    <div class={cx('verdict', k)}>
      <span class="vi"><I size={18} /></span>
      <div><strong>{t}</strong><p>{r.summary}</p></div>
    </div>
  );
}

// The path as one horizontal line: host, vsys, link, vsys, host.
export function PathStrip({ r, cfg }) {
  const color = (v, z) => cfg?.zones.find((x) => x.vsys === v && x.name === z)?.color || 'gray';
  const s = r.sessions;
  const failedAt = r.ok ? -1 : s.findIndex((x) => x.dead);
  const reached = r.steps.some((x) => x.stage === 'server');
  const replyLost = r.steps.some((x) => x.stage === 'return' && !x.ok);
  const vname = (id) => cfg?.vsys.find((v) => v.id === id)?.name;
  return (
    <div class="strip scroll-x">
      <div class="strip-in">
        <div class="sp-host"><HostIcon host={r.src} /><b>{r.src?.name}</b><span class="mono">{r.src?.ip}</span></div>
        {s.map((x, i) => {
          const natS = x.xlate.src !== x.orig.src;
          const natD = x.xlate.dst !== x.orig.dst || x.xlate.dport !== x.orig.dport;
          return [
            <span key={`l${i}`} class="sp-line"><i /></span>,
            <div key={i} class={cx('sp-fw', (i === failedAt || (r.status === 'threat' && i === s.length - 1)) && 'bad')}>
              <span class="sp-v">{x.vsys} {vname(x.vsys)}</span>
              <span class="sp-z"><span class="muted">{tr`from`}</span><Zone name={x.from || tr`no zone`} color={color(x.vsys, x.from)} /><span class="muted">{tr`to`}</span>{x.to ? <Zone name={x.to} color={color(x.vsys, x.to)} /> : <span class="act no">{tr`nowhere`}</span>}</span>
              <span class="sp-r">{x.rule ? <>{x.action === 'allow' ? <Check size={13} className="g" /> : <X size={13} className="r" />}{x.rule}</> : <span class="muted">{tr`never reached a rule`}</span>}</span>
              {natS && <span class="sp-n mono">{tr`source `}{x.xlate.src}</span>}
              {natD && <span class="sp-n mono">{tr`destination `}{x.xlate.dst}:{x.xlate.dport}</span>}
            </div>,
          ];
        })}
        <span class={cx('sp-line', !reached && !r.ok && 'cut')}><i /></span>
        <div class={cx('sp-host', !reached && !r.ok && 'dim')}><HostIcon host={r.target} /><b>{r.target?.name || r.flow.to}</b><span class="mono">{r.dst}:{r.flow.port}</span></div>
      </div>
      {replyLost && <div class="sp-back"><Undo2 size={14} />{tr`The packet arrived. The reply is what gets lost.`}</div>}
    </div>
  );
}

// Which screen holds the thing that decided this step.
const SCREEN = { policy: ['security', tr`Open this rule`], nat: ['nat', tr`Open this NAT rule`], route: ['vrs', tr`Open the virtual router`], ingress: ['interfaces', tr`Open the interface`] };

export function Steps({ r, open }) {
  return (
    <ol class="steps">
      {r.steps.map((s, i) => <Step key={i} s={s} open={open} />)}
    </ol>
  );
}

function Step({ s, open: jump }) {
  const [open, setOpen] = useState(s.ok === false && !!s.evals);
  const I = s.ok === false ? X : s.ok === null ? Minus : Check;
  const hit = s.evals?.find((e) => e.match);
  const name = { policy: hit?.name, nat: s.natRule, route: s.vr, ingress: s.iface }[s.stage];
  const to = jump && s.vsys && name && SCREEN[s.stage];
  return (
    <li class={cx('step', s.ok === false ? 'no' : s.ok === null ? 'warn' : 'ok')}>
      <span class="si"><I size={13} /></span>
      <div>
        <p class="st">{s.title}{s.vsys && <span class="muted">{tr` in `}{s.vsys}</span>}</p>
        <p class="sd">{s.detail}{to && <> <button type="button" class="link" onClick={() => jump({ page: to[0], vsys: s.vsys, name })}>{to[1]}</button></>}</p>
        {s.evals?.length > 0 && (
          <>
            <button type="button" class="link" onClick={() => setOpen(!open)}>{open ? tr`Hide` : tr`Show`}{' '}{s.evals.length === 1 ? tr`the rule it checked` : tr`the ${s.evals.length} rules it checked`}</button>
            {open && (
              <ol class="evals">
                {s.evals.map((e, i) => (
                  <li key={i} class={e.match ? 'hit' : ''}><b>{e.name}</b><span>{e.match ? e.note || tr`matches, the search stops here` : tr`skipped: ${e.why}`}</span></li>
                ))}
              </ol>
            )}
          </>
        )}
      </div>
    </li>
  );
}

export function Trace({ r, cfg, open }) {
  return (
    <div class="trace">
      <Verdict r={r} />
      <PathStrip r={r} cfg={cfg} />
      <Steps r={r} open={open} />
    </div>
  );
}
