import { useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { HostIcon } from '../ui/Trace.jsx';
import { cx } from '../ui/kit.jsx';
import { segmentOf, segmentLabel } from '../engine/simulate.js';
import { onCall, useStore, set } from '../store.js';
import { baseConfig, baseLab } from '../data/company.js';
import { tr } from '../i18n.js';

// Drawn from the running config, so a new VLAN or host shows up after a commit.
export function Topology() {
  const inc = useStore((s) => (onCall(s) ? s.incident : null));
  const running = useStore((s) => s.running);
  const live = useStore((s) => s.lab);
  // During an incident the map is the documentation. Reality is what you have to go and look at.
  const doc = useMemo(() => inc && (inc.code ? { config: baseConfig(), lab: baseLab() } : inc.before), [inc]);
  const cfg = doc ? doc.config : running;
  const lab = doc ? doc.lab : live;
  const last = useStore((s) => (onCall(s) ? null : s.last)); // the line would show where it breaks
  const box = useRef();
  const [path, setPath] = useState(null);

  const l3 = cfg.interfaces.filter((i) => i.ip);
  const count = {};
  l3.filter((i) => i.tag).forEach((i) => (count[i.tag] = (count[i.tag] || new Set()).add(i.vsys)));
  const links = Object.keys(count).filter((t) => count[t].size > 1);
  const isLink = (i) => links.includes(String(i.tag));
  const placed = new Set(l3.map(segmentOf));
  const lost = lab.hosts.filter((h) => !h.internet && !placed.has(h.segment));
  const net = lab.hosts.filter((h) => h.internet);

  const zonesOf = (v) => {
    const used = l3.filter((i) => i.vsys === v && !isLink(i));
    const rows = cfg.zones.filter((z) => z.vsys === v).map((z) => ({ z, ifs: used.filter((i) => i.zone === z.name) })).filter((x) => x.ifs.length);
    const bare = used.filter((i) => !i.zone);
    return bare.length ? [...rows, { z: { name: tr`No zone`, color: 'red' }, ifs: bare }] : rows;
  };

  /* overlay for the last test */
  useLayoutEffect(() => {
    if (!last || last.candidate || !box.current) return setPath(null);
    // Orthogonal route through the gutters, so the line never runs over a label.
    const draw = () => {
      const root = box.current;
      if (!root) return;
      const R = root.getBoundingClientRect();
      const at = (e) => {
        if (!e) return null;
        const q = e.getBoundingClientRect();
        return { l: q.left - R.left + root.scrollLeft, t: q.top - R.top, b: q.bottom - R.top, cx: q.left + q.width / 2 - R.left + root.scrollLeft, cy: q.top + q.height / 2 - R.top };
      };
      const one = (sel) => root.querySelector(sel);
      const chip = (h) => h && one(`[data-k="${CSS.escape(`h:${h.id}`)}"]`);
      const panel = (v) => at(one(`.t-v.${CSS.escape(v)}`));
      const gutter = (v) => panel(v).l + 7;
      const net = at(one('.t-net'));
      const link = at(one('.t-taps'));
      const pts = [];
      const add = (x, y) => pts.push([x, y]);
      // from a machine to the gutter level next to it, or the other way round
      const leg = (h, v, back) => {
        const c = chip(h);
        const q = at(c);
        if (!q) return;
        const z = c.closest('.t-zone');
        const l = h.internet ? [[q.cx, net.b], [q.cx, net.b + 7]] : z ? [[q.cx, q.b], [q.cx, at(z).b + 3]] : [];
        if (l.length && v) l.push([gutter(v), l[1][1]]);
        (back ? l.reverse() : l).forEach(([x, y]) => add(x, y));
      };
      const reached = last.steps.some((x) => x.stage === 'server');
      const ss = last.sessions;
      if (!ss.length) {
        leg(last.src);
        if (reached) leg(last.target, null, true);
      }
      ss.forEach((x, i) => {
        const g = gutter(x.vsys);
        if (!i) leg(last.src, x.vsys);
        else if (link) add(g, link.b + 5);
        if (x.dead || !x.egress) {
          if (i) add(g, panel(x.vsys).b - 14);
          else if (last.src.internet) add(g, panel(x.vsys).t + 14);
          return;
        }
        if (isLink(x.egress)) {
          if (link) add(g, link.b + 5);
        } else if (i === ss.length - 1 && reached && chip(last.target)) leg(last.target, x.vsys, true);
        else {
          const z = at(one(`[data-k="${CSS.escape(`z:${x.vsys}/${x.to}`)}"]`));
          if (z) add(g, z.b + 3);
        }
      });
      if (pts.length < 2) return setPath(null);
      setPath({ d: pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x} ${y}`).join(' '), end: pts[pts.length - 1], w: root.scrollWidth, h: root.scrollHeight });
    };
    draw();
    const ro = new ResizeObserver(draw);
    ro.observe(box.current);
    return () => ro.disconnect();
  }, [last, cfg, lab]);

  const pick = (h) => set({ tester: { from: h.id } });
  const Host = ({ h }) => (
    <button type="button" class={cx('t-host', h.off && 'off', path && [last.src?.id, last.target?.id].includes(h.id) && 'in')} data-k={`h:${h.id}`} onClick={() => pick(h)} title={tr`${h.ip}. Click to sit at this machine.`}>
      <HostIcon host={h} size={14} />{h.name}
    </button>
  );

  return (
    <div class="topo" ref={box}>
      <div class="t-net">
        <span class="t-title">Internet</span>
        <div class="t-hosts">{net.map((h) => <Host key={h.id} h={h} />)}</div>
      </div>
      <div class="t-vs">
        {cfg.vsys.map((v) => (
          <div class={`t-v ${v.id}`} key={v.id}>
            <span class="t-title">{v.name} <span class="muted">{v.id}</span></span>
            {zonesOf(v.id).map(({ z, ifs }) => (
              <div class={`t-zone c-${z.color}`} key={z.name} data-k={`z:${v.id}/${z.name}`}>
                <span class="t-zn">{z.name}</span>
                {ifs.map((i) => (
                  <div key={i.name} class="t-if">
                    <span class="mono muted">{i.ip}{i.tag ? `, VLAN ${i.tag}` : ''}</span>
                    <div class="t-hosts">{lab.hosts.filter((h) => h.segment === segmentOf(i)).map((h) => <Host key={h.id} h={h} />)}</div>
                  </div>
                ))}
              </div>
            ))}
          </div>
        ))}
      </div>
      {links.map((t) => (
        <div class="t-link" key={t}>
          <span class="t-title">{segmentLabel(`vlan:${t}`, lab)}</span>
          <div class="t-taps">{cfg.vsys.map((v) => {
            const i = l3.find((x) => x.vsys === v.id && String(x.tag) === t);
            return <span key={v.id} class="mono" data-k={i ? `l:${i.name}` : ''}>{i ? i.ip : ''}</span>;
          })}</div>
        </div>
      ))}
      {lost.length > 0 && (
        <div class="t-lost">
          <span class="muted">{tr`No firewall interface on their VLAN yet`}</span>
          <div class="t-hosts">{lost.map((h) => <Host key={h.id} h={h} />)}</div>
        </div>
      )}
      {path && (
        <svg class={cx('t-path', last.ok ? 'ok' : 'no')} width={path.w} height={path.h} aria-hidden="true">
          <path d={path.d} />
          <circle cx={path.end[0]} cy={path.end[1]} r="5" />
          <circle class="run" r="4"><animateMotion dur="2.4s" repeatCount="indefinite" path={path.d} /></circle>
        </svg>
      )}
    </div>
  );
}
