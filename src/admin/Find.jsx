// Global find: a name, an address, a port, a user. An address also finds the networks that contain it.
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { Search } from 'lucide-react';
import { Dialog, cx } from '../ui/kit.jsx';
import { SCHEMAS } from './schema.jsx';
import { addressRanges } from '../engine/resolve.js';
import { inRanges, isIp } from '../engine/ip.js';
import { go, set, useStore } from '../store.js';
import { tr } from '../i18n.js';

const RULES = ['security', 'nat', 'pbf', 'decryption'];
const OBJECTS = ['addresses', 'addressGroups', 'edls', 'apps', 'appGroups', 'appFilters', 'services', 'serviceGroups', 'urlCats', 'tags', 'schedules', 'avProfiles', 'spyProfiles', 'vulnProfiles', 'urlProfiles', 'fileProfiles', 'profileGroups', 'zones', 'interfaces', 'vrs', 'mgmtProfiles', 'userGroups'];

function search(cfg, lab, q) {
  const s = q.trim().toLowerCase();
  if (s.length < 2) return [];
  const out = [];
  const ip = isIp(s);
  const where = (o) => {
    const skip = ['id', 'loc', 'vsys', 'color', 'kind', 'type'];
    const k = Object.keys(o).find((x) => !skip.includes(x) && JSON.stringify(o[x]).toLowerCase().includes(s));
    return k === 'name' ? 'name' : k && 'content';
  };
  RULES.forEach((page) => cfg.vsys.forEach(({ id: vsys }) => cfg[page][vsys].forEach((o) => {
    let hit = where(o);
    let note = '';
    if (!hit && ip) {
      const side = ['src', 'dst'].find((k) => o[k].some((n) => n !== 'any' && inRanges(s, addressRanges(cfg, vsys, n))));
      if (side) [hit, note] = ['content', tr`${side === 'src' ? tr`source` : tr`destination`} covers ${s}`];
    }
    if (hit) out.push({ page, vsys, name: o.name, rank: hit === 'name' ? 0 : 2, note });
  })));
  OBJECTS.forEach((page) => cfg[page].forEach((o) => {
    let hit = where(o);
    let note = o.value || (o.ip ? `${o.ip}${o.zone ? `, ${o.zone}` : ''}` : '');
    if (!hit && ip && page === 'addresses' && inRanges(s, addressRanges(cfg, 'shared', o.name))) [hit, note] = ['content', tr`${o.value} contains it`];
    if (hit) out.push({ page, vsys: o.vsys || (o.loc !== 'shared' && o.loc) || '', name: o.name, rank: hit === 'name' ? 0 : 1, note });
  }));
  lab.hosts.forEach((o) => where(o) && out.push({ page: 'hosts', vsys: '', name: o.name, rank: o.name.toLowerCase().includes(s) || o.ip === s ? 0 : 1, note: `${o.ip}${o.user ? `, ${o.user}` : ''}` }));
  return out.sort((a, b) => a.rank - b.rank).slice(0, 60);
}

export function Find() {
  const cfg = useStore((s) => s.candidate);
  const lab = useStore((s) => s.lab);
  const [q, setQ] = useState('');
  const [at, setAt] = useState(0);
  const list = useMemo(() => search(cfg, lab, q), [q, cfg, lab]);
  const field = useRef();
  const box = useRef();
  useEffect(() => field.current.focus(), []);
  useEffect(() => box.current?.querySelector('.on')?.scrollIntoView({ block: 'nearest' }), [at]);
  const key = (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      setAt((n) => Math.max(0, Math.min(list.length - 1, n + (e.key === 'ArrowDown' ? 1 : -1))));
    } else if (e.key === 'Enter' && list[at]) go(list[at]);
  };
  return (
    <Dialog title="Global Find" fixed="fixed" onClose={() => set({ find: false })}>
      <div class="gf">
        <div class="find"><Search size={15} /><input ref={field} type="search" aria-label={tr`Search the whole configuration`} placeholder="pc-dev01, 10.10.20.51, 8443, marie" value={q} onInput={(e) => { setQ(e.currentTarget.value); setAt(0); }} onKeyDown={key} spellcheck={false} /></div>
        <ul ref={box}>
          {list.map((r, i) => (
            <li key={`${r.page}${r.vsys}${r.name}`}><button type="button" class={cx(i === at && 'on')} onClick={() => go(r)}><b>{r.name}</b><span class="muted">{r.note}</span><span class="muted">{SCHEMAS[r.page].title}{r.vsys && `, ${r.vsys}`}</span></button></li>
          ))}
        </ul>
        {!list.length && <p class="empty">{q.trim().length < 2 ? tr`Rules, objects, interfaces, routes, hosts. Type an address to see every network and rule that covers it.` : tr`Nothing matches "${q}".`}</p>}
      </div>
    </Dialog>
  );
}
