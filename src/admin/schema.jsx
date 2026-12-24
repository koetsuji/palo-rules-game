// Every configurable thing, described once: columns for the grid, tabs and fields for the editor.
import { Laptop, FolderTree, ListPlus, ShieldCheck, FileText } from 'lucide-react';
import { Zone, Tag, Action } from '../ui/kit.jsx';
import { isCidr, isIp, isRange, literalRanges, inCidr, network } from '../engine/ip.js';
import { allApps, visible, groupMembers, isSite } from '../engine/resolve.js';
import { APP_CATEGORIES, URL_CATEGORIES, PREDEFINED_SERVICES } from '../engine/apps.js';
import { segmentLabel, routeTable } from '../engine/simulate.js';
import { secRule, natRule, pbfRule, decRule } from '../data/company.js';
import { uid } from '../engine/config.js';
import { tr } from '../i18n.js';

export const COLORS = ['gray', 'blue', 'green', 'teal', 'purple', 'pink', 'amber', 'red'];
const ACTIONS = ['allow', 'deny', 'drop', 'reset-client', 'reset-server', 'reset-both'];
const THREAT_ACTIONS = ['allow', 'alert', 'drop', 'reset-both'];
export const URL_ACTIONS = ['allow', 'alert', 'block'];
const yes = (v) => (v ? 'Yes' : <span class="muted">No</span>);

/* ---------- option lists ---------- */

export const zoneColor = (cfg, vsys, name) => cfg.zones.find((z) => z.vsys === vsys && z.name === name)?.color || 'gray';
export const opt = {
  zones: ({ cfg, vsys }) => cfg.zones.filter((z) => z.vsys === vsys).map((z) => ({ value: z.name, note: cfg.interfaces.filter((i) => i.vsys === vsys && i.zone === z.name).map((i) => i.name).join(', ') })),
  addresses: ({ cfg, vsys }) => [
    ...visible(cfg.addresses, vsys).map((o) => ({ value: o.name, note: o.value })),
    ...visible(cfg.addressGroups, vsys).map((o) => ({ value: o.name, note: 'address group' })),
    ...visible(cfg.edls, vsys).map((o) => ({ value: o.name, note: 'external dynamic list' })),
  ],
  plainAddresses: ({ cfg, vsys }) => visible(cfg.addresses, vsys).map((o) => ({ value: o.name, note: o.value })),
  apps: ({ cfg, vsys }) => [
    ...visible(cfg.appGroups, vsys).map((o) => ({ value: o.name, note: `group: ${o.members.join(', ')}` })),
    ...visible(cfg.appFilters, vsys).map((o) => ({ value: o.name, note: 'filter' })),
    ...allApps(cfg, vsys).map((o) => ({ value: o.name, note: (o.ports || []).join(', ') })),
  ],
  services: ({ cfg, vsys }) => [
    { value: 'application-default', note: tr`only the usual port of each application` },
    ...opt.portServices({ cfg, vsys }),
  ],
  portServices: ({ cfg, vsys }) => [
    ...visible(cfg.serviceGroups, vsys).map((o) => ({ value: o.name, note: 'service group' })),
    ...[...visible(cfg.services, vsys), ...PREDEFINED_SERVICES].map((o) => ({ value: o.name, note: `${o.proto}/${o.port}` })),
  ],
  urls: ({ cfg, vsys }) => [
    ...visible(cfg.urlCats, vsys).map((o) => ({ value: o.name, note: o.entries.join(', ') })),
    ...URL_CATEGORIES.map((value) => ({ value, note: 'built in' })),
  ],
  tags: ({ cfg, vsys }) => visible(cfg.tags, vsys).map((o) => ({ value: o.name, note: o.desc })),
  users: ({ cfg, lab }) => [
    { value: 'known-user', note: tr`anyone identified by User-ID` }, { value: 'unknown', note: tr`nobody identified` },
    ...cfg.userGroups.map((g) => ({ value: g.name, note: `group: ${g.members.join(', ')}` })),
    ...opt.people({ lab }),
  ],
  people: ({ lab }) => [...new Set(lab.hosts.map((h) => h.user).filter(Boolean))].map((u) => ({ value: u, note: lab.hosts.filter((h) => h.user === u).map((h) => h.name).join(', ') })),
  l3: ({ cfg, vsys }) => cfg.interfaces.filter((i) => i.ip && (!vsys || i.vsys === vsys)).map((i) => ({ value: i.name, note: i.ip })),
  named: (k) => ({ cfg, vsys }) => [{ value: '', label: 'None' }, ...visible(cfg[k], vsys).map((o) => ({ value: o.name, label: o.name }))],
  segments: ({ cfg, lab }) => [
    { group: tr`VLANs on the core switch`, items: lab.vlans.map((v) => ({ value: `vlan:${v.tag}`, label: `VLAN ${v.tag} (${v.name})` })) },
    { group: tr`Untagged ports`, items: cfg.interfaces.filter((i) => i.ip && !i.tag).map((i) => ({ value: `port:${i.name}`, label: i.name })) },
    { group: tr`Outside`, items: [{ value: 'internet', label: tr`The Internet` }] },
  ],
};

export const isAddress = (s) => !!literalRanges(s);
const loc = { k: 'loc', type: 'select', label: 'Location', hint: tr`Shared objects can be used in every vsys.`, options: ({ cfg }) => [{ value: 'shared', label: 'Shared' }, ...cfg.vsys.map((v) => ({ value: v.id, label: `${v.id} ${v.name}` }))] };
const name = { k: 'name', type: 'text', label: 'Name' };
const desc = { k: 'desc', type: 'text', label: 'Description', full: true };
const where = { h: 'Location', cell: (o) => (o.loc === 'shared' ? 'Shared' : o.loc), low: true };
export const tagsCell = ({ cfg, vsys }, l) => (l || []).map((t) => <Tag key={t} name={t} color={visible(cfg.tags, vsys).find((x) => x.name === t)?.color} />);

// What hides behind a name, so nobody has to leave the rulebase to find out.
const HOLDERS = { addr: ['addresses', 'addressGroups', 'edls'], app: ['appGroups', 'appFilters', 'apps'], svc: ['services', 'serviceGroups'], url: ['urlCats'] };
export function holder(cfg, vsys, kind, name) {
  for (const coll of HOLDERS[kind] || []) {
    const item = visible(cfg[coll], vsys).find((o) => o.name === name);
    if (item) return { coll, item };
  }
  return null;
}
const inside = (cfg, vsys, { coll, item }) => {
  if (coll === 'addresses') return item.value;
  if (coll === 'addressGroups') return groupMembers(cfg, vsys, item).map((m) => `${m} (${visible(cfg.addresses, vsys).find((a) => a.name === m)?.value || 'group'})`).join('\n');
  if (coll === 'edls' || coll === 'urlCats') return item.entries.join('\n');
  if (coll === 'services') return `${item.proto}/${item.port}`;
  if (coll === 'apps') return item.ports.join(', ');
  if (coll === 'appFilters') return `risk ${item.risks.join(', ') || 'any'}`;
  return item.members.join('\n');
};
const Name = ({ ctx, kind, name }) => {
  const h = ctx?.open && kind && name !== 'any' && holder(ctx.cfg, ctx.vsys, kind, name);
  if (!h) return <span>{name}</span>;
  return <button type="button" class="obj" title={tr`${inside(ctx.cfg, ctx.vsys, h)}\nClick to open`} onClick={() => ctx.open(h.coll, h.item)}>{name}</button>;
};
const AddrIcon = ({ ctx, name }) => {
  if (name === 'any' || !ctx) return null;
  const I = ctx.cfg.addressGroups.some((g) => g.name === name) ? FolderTree : ctx.cfg.edls.some((g) => g.name === name) ? ListPlus : Laptop;
  return <I size={13} />;
};
const List = ({ v, neg, ctx, kind }) => (
  <span class="stack">
    {(v || []).slice(0, 4).map((x, i) => <span key={x} class={x === 'any' ? 'muted' : ''}>{kind === 'addr' && <AddrIcon ctx={ctx} name={x} />}{neg && <span class="not">{i ? 'nor ' : 'not '}</span>}<Name ctx={ctx} kind={kind} name={x} /></span>)}
    {(v || []).length > 4 && <span class="muted">{v.length - 4}{tr` more`}</span>}
  </span>
);
const Zones = ({ ctx, v }) => <span class="stack">{v.map((z) => (z === 'any' ? <span key={z} class="muted">any</span> : <Zone key={z} name={z} color={zoneColor(ctx.cfg, ctx.vsys, z)} />))}</span>;
const profileTitle = (p) => (p.mode === 'group' ? `Group ${p.group}` : ['av', 'spy', 'vuln', 'url', 'file'].map((k) => p[k]).filter(Boolean).join(', '));

const sevFields = ['critical', 'high', 'medium', 'low', 'informational'].map((s) => ({ k: `severities.${s}`, type: 'select', label: `${s[0].toUpperCase()}${s.slice(1)} severity`, options: () => THREAT_ACTIONS }));
const threatProfile = (title, singular, coll, intro) => ({
  coll, title, singular, scope: 'object', intro,
  columns: [{ h: 'Critical', cell: (o) => <Action value={o.severities.critical} /> }, { h: 'High', cell: (o) => <Action value={o.severities.high} /> }, { h: 'Medium', cell: (o) => <Action value={o.severities.medium} /> }, { h: 'Low', cell: (o) => <Action value={o.severities.low} />, low: true }, where],
  make: () => ({ severities: { critical: 'reset-both', high: 'reset-both', medium: 'alert', low: 'allow', informational: 'allow' } }), check: () => ({}),
  tabs: [{ id: 'g', label: 'General', fields: [name, loc, ...sevFields] }],
});

const natSource = (r) => (r.sType === 'none' ? <span class="muted">none</span> : (
  <span class="stack"><span>{{ dipp: 'dynamic-ip-and-port', 'dynamic-ip': 'dynamic-ip', 'static-ip': 'static-ip' }[r.sType]}</span><span class="muted">{r.sType === 'dipp' && r.sAddrType !== 'translated' ? r.sIf : (r.sAddr || []).join(', ')}{r.biDir ? ', bi-directional' : ''}</span></span>
));

/* ---------- schemas ---------- */

export const SCHEMAS = {
  security: {
    coll: 'security', title: 'Security', singular: 'security rule', scope: 'rule',
    intro: tr`Read from the top, first match wins. Addresses are the ones before NAT, the destination zone is the one after NAT.`,
    columns: [
      { h: 'Tags', cell: (r, c) => <span class="row-tags">{tagsCell(c, r.tags)}</span>, low: true },
      { h: 'Type', cell: (r) => r.type, low: true },
      { g: 'Source', h: 'Zone', cell: (r, c) => <Zones ctx={c} v={r.from} /> },
      { g: 'Source', h: 'Address', cell: (r, c) => <List v={r.src} neg={r.negSrc} ctx={c} kind="addr" /> },
      { g: 'Source', h: 'User', cell: (r) => <List v={r.user} />, low: true },
      { g: 'Destination', h: 'Zone', cell: (r, c) => <Zones ctx={c} v={r.to} /> },
      { g: 'Destination', h: 'Address', cell: (r, c) => <List v={r.dst} neg={r.negDst} ctx={c} kind="addr" /> },
      { h: 'Application', cell: (r, c) => <List v={r.app} ctx={c} kind="app" /> },
      { h: 'Service', cell: (r, c) => <span class="stack"><List v={r.service} ctx={c} kind="svc" />{!r.url.includes('any') && <span class="urls"><List v={r.url} ctx={c} kind="url" /></span>}</span> },
      { h: 'Action', stick: true, cell: (r) => <Action value={r.action} /> },
      { h: 'Profile', cell: (r) => (r.profile?.mode && r.profile.mode !== 'none' ? <span class="ico-t c-blue" title={profileTitle(r.profile)}><ShieldCheck size={15} /></span> : <span class="muted">none</span>), low: true },
      { h: 'Options', cell: (r) => (r.logEnd || r.logStart ? <span class="ico-t c-teal" title={`Log at session ${[r.logStart && 'start', r.logEnd && 'end'].filter(Boolean).join(' and ')}`}><FileText size={15} /></span> : <span class="muted">none</span>), low: true },
      { h: 'Hit Count', cell: (r, c) => c.hits[`${c.vsys}/${r.id}`]?.n || <span class="muted">0</span>, num: true, low: true },
    ],
    make: () => ({ ...secRule('', { from: [], to: [] }), id: uid('s') }),
    check: (r) => ({ from: !r.from.length && tr`Pick at least one zone, or type any`, to: !r.to.length && tr`Pick at least one zone, or type any` }),
    tabs: [
      { id: 'general', label: 'General', fields: [name, { k: 'type', type: 'select', label: 'Rule type', options: () => [{ value: 'universal', label: 'universal (default)' }, 'intrazone', 'interzone'] }, desc, { k: 'tags', type: 'members', label: 'Tags', options: opt.tags, full: true, create: 'tags' }] },
      { id: 'source', label: 'Source', fields: [
        { k: 'from', type: 'members', label: 'Source Zone', any: true, strict: true, options: opt.zones },
        { k: 'src', type: 'members', label: 'Source Address', any: true, options: opt.addresses, literal: isAddress, create: 'addresses' },
        { k: 'user', type: 'members', label: 'Source User', any: true, options: opt.users, hint: tr`Needs User-ID enabled on the zone.` },
        { k: 'negSrc', type: 'check', label: tr`Negate the source addresses: match everything except them`, full: true },
      ] },
      { id: 'destination', label: 'Destination', fields: [
        { k: 'to', type: 'members', label: 'Destination Zone', any: true, strict: true, options: opt.zones },
        { k: 'dst', type: 'members', label: 'Destination Address', any: true, options: opt.addresses, literal: isAddress, create: 'addresses' },
        { k: 'negDst', type: 'check', label: tr`Negate the destination addresses: match everything except them`, full: true },
      ] },
      { id: 'app', label: 'Application', fields: [{ k: 'app', type: 'members', label: 'Applications', any: true, options: opt.apps, full: true, hint: tr`App-ID recognises the application from the traffic, not from the port.` }] },
      { id: 'service', label: 'Service/URL Category', fields: [
        { k: 'service', type: 'members', label: 'Service', any: true, options: opt.services, create: 'services', hint: tr`application-default keeps each application on its usual port.` },
        { k: 'url', type: 'members', label: 'URL category', any: true, options: opt.urls, create: 'urlCats', hint: tr`Pick your own list of sites here to allow only those.` },
      ] },
      { id: 'actions', label: 'Actions', fields: [
        { k: 'action', type: 'select', label: 'Action', options: () => ACTIONS },
        { k: 'schedule', type: 'select', label: 'Schedule', options: ({ cfg, vsys }) => [{ value: 'none', label: 'Always' }, ...visible(cfg.schedules, vsys).map((s) => s.name)] },
        { k: 'logStart', type: 'check', label: 'Log at session start' }, { k: 'logEnd', type: 'check', label: 'Log at session end' },
        { k: 'profile.mode', type: 'seg', label: 'Security profiles', full: true, options: () => [{ value: 'none', label: 'None' }, { value: 'group', label: 'Group' }, { value: 'profiles', label: 'Profiles' }] },
        { k: 'profile.group', type: 'select', label: 'Profile group', full: true, options: opt.named('profileGroups'), when: (r) => r.profile?.mode === 'group' },
        ...[['av', 'Antivirus', 'avProfiles'], ['spy', 'Anti-spyware', 'spyProfiles'], ['vuln', 'Vulnerability protection', 'vulnProfiles'], ['url', 'URL filtering', 'urlProfiles'], ['file', 'File blocking', 'fileProfiles']]
          .map(([k, label, c]) => ({ k: `profile.${k}`, type: 'select', label, options: opt.named(c), when: (r) => r.profile?.mode === 'profiles' })),
      ] },
    ],
  },

  nat: {
    coll: 'nat', title: 'NAT', singular: 'NAT rule', scope: 'rule',
    intro: tr`Everything here describes the packet before translation, destination zone included. First match wins here too.`,
    columns: [
      { h: 'Tags', cell: (r, c) => <span class="row-tags">{tagsCell(c, r.tags)}</span>, low: true },
      { g: 'Original Packet', h: 'Source Zone', cell: (r, c) => <Zones ctx={c} v={r.from} /> },
      { g: 'Original Packet', h: 'Destination Zone', cell: (r, c) => (r.to ? <Zones ctx={c} v={[r.to]} /> : <span class="muted">none</span>) },
      { g: 'Original Packet', h: 'Source Address', cell: (r, c) => <List v={r.src} ctx={c} kind="addr" /> },
      { g: 'Original Packet', h: 'Destination Address', cell: (r, c) => <List v={r.dst} ctx={c} kind="addr" /> },
      { g: 'Original Packet', h: 'Service', cell: (r) => <List v={[r.service]} />, low: true },
      { g: 'Translated Packet', h: 'Source Translation', cell: natSource },
      { g: 'Translated Packet', h: 'Destination Translation', cell: (r) => (r.dType === 'none' ? <span class="muted">none</span> : <span class="stack"><span>{r.dAddr}</span>{r.dPort && <span class="muted">port {r.dPort}</span>}</span>) },
    ],
    make: () => ({ ...natRule('', { from: [] }), id: uid('n') }),
    check: (r) => ({
      from: !r.from.length && tr`Pick at least one zone, or type any`, to: !r.to && tr`Pick the zone the original destination routes to`,
      sIf: r.sType === 'dipp' && r.sAddrType === 'interface' && !r.sIf && tr`Pick the interface whose address is used`,
      sAddr: r.sType !== 'none' && (r.sType !== 'dipp' || r.sAddrType === 'translated') && !r.sAddr.length && tr`Add the translated address`,
      dAddr: r.dType !== 'none' && !r.dAddr && tr`Add the translated address`,
    }),
    tabs: [
      { id: 'general', label: 'General', fields: [name, desc, { k: 'tags', type: 'members', label: 'Tags', options: opt.tags, full: true }] },
      { id: 'original', label: 'Original Packet', fields: [
        { k: 'from', type: 'members', label: 'Source Zone', any: true, strict: true, options: opt.zones },
        { k: 'src', type: 'members', label: 'Source Address', any: true, options: opt.addresses, literal: isAddress, create: 'addresses' },
        { k: 'dst', type: 'members', label: 'Destination Address', any: true, options: opt.addresses, literal: isAddress, create: 'addresses' },
        { k: 'to', type: 'members', single: true, label: 'Destination Zone', options: opt.zones, hint: tr`Where the route for the original destination points.` },
        { k: 'toIf', type: 'select', label: 'Destination interface', options: (c) => ['any', ...opt.l3(c).map((o) => o.value)] },
        { k: 'service', type: 'members', single: true, any: true, label: 'Service', options: opt.portServices, create: 'services' },
      ] },
      { id: 'translated', label: 'Translated Packet', fields: [
        { k: 'sType', type: 'select', label: 'Source translation', full: true, options: () => [{ value: 'none', label: 'None' }, { value: 'dipp', label: 'Dynamic IP and port (many share one address)' }, { value: 'dynamic-ip', label: 'Dynamic IP (pool)' }, { value: 'static-ip', label: 'Static IP (one to one)' }] },
        { k: 'sAddrType', type: 'seg', label: 'Address type', full: true, when: (r) => r.sType === 'dipp', options: () => [{ value: 'interface', label: 'Interface address' }, { value: 'translated', label: 'Translated address' }] },
        { k: 'sIf', type: 'select', label: 'Interface', full: true, when: (r) => r.sType === 'dipp' && r.sAddrType === 'interface', options: (c) => [{ value: '', label: tr`Pick an interface` }, ...opt.l3(c).map((o) => ({ value: o.value, label: `${o.value} (${o.note})` }))] },
        { k: 'sAddr', type: 'members', label: 'Translated address', full: true, options: opt.addresses, literal: isAddress, create: 'addresses', when: (r) => r.sType !== 'none' && (r.sType !== 'dipp' || r.sAddrType === 'translated') },
        { k: 'biDir', type: 'check', label: tr`Bi-directional: also translate connections coming in`, full: true, when: (r) => r.sType === 'static-ip' },
        { k: 'dType', type: 'select', label: 'Destination translation', full: true, options: () => [{ value: 'none', label: 'None' }, { value: 'static', label: 'Static IP' }] },
        { k: 'dAddr', type: 'members', single: true, label: 'Translated address', options: opt.addresses, literal: isAddress, create: 'addresses', when: (r) => r.dType !== 'none' },
        { k: 'dPort', type: 'text', label: 'Translated port', hint: tr`Leave empty to keep the original port.`, when: (r) => r.dType !== 'none' },
      ] },
    ],
  },

  pbf: {
    coll: 'pbf', title: 'Policy Based Forwarding', singular: 'forwarding rule', scope: 'rule', intro: tr`Overrides the routing table for the traffic it matches.`,
    columns: [
      { h: 'Source zone', cell: (r, c) => <Zones ctx={c} v={r.from} /> }, { h: 'Source address', cell: (r) => <List v={r.src} /> }, { h: 'Destination address', cell: (r) => <List v={r.dst} /> },
      { h: 'Service', cell: (r) => r.service }, { h: 'Action', cell: (r) => <Action value={r.action} /> }, { h: 'Egress', cell: (r) => (r.action === 'forward' ? `${r.egress} ${r.nextHop}` : <span class="muted">none</span>) },
    ],
    make: () => ({ ...pbfRule('', { from: [] }), id: uid('p') }),
    check: (r) => ({ from: !r.from.length && tr`Pick a zone`, egress: r.action === 'forward' && !r.egress && tr`Pick an interface`, nextHop: r.nextHop && !isIp(r.nextHop) && tr`Not an address` }),
    tabs: [{ id: 'g', label: 'Rule', fields: [
      name, { k: 'from', type: 'members', label: 'Source zone', options: opt.zones },
      { k: 'src', type: 'members', label: 'Source address', any: true, options: opt.addresses, literal: isAddress, full: true }, { k: 'dst', type: 'members', label: 'Destination address', any: true, options: opt.addresses, literal: isAddress, full: true },
      { k: 'service', type: 'members', single: true, any: true, label: 'Service', options: opt.portServices }, { k: 'action', type: 'select', label: 'Action', options: () => ['forward', 'discard', 'no-pbf'] },
      { k: 'egress', type: 'select', label: 'Egress interface', options: (c) => [{ value: '', label: tr`Pick an interface` }, ...opt.l3(c).map((o) => ({ value: o.value, label: `${o.value} (${o.note})` }))], when: (r) => r.action === 'forward' }, { k: 'nextHop', type: 'text', label: 'Next hop', when: (r) => r.action === 'forward' },
    ] }],
  },

  decryption: {
    coll: 'decryption', title: 'Decryption', singular: 'decryption rule', scope: 'rule', intro: tr`Profiles cannot read encrypted traffic. Put the no-decrypt exceptions first.`,
    columns: [
      { h: 'Source zone', cell: (r, c) => <Zones ctx={c} v={r.from} /> }, { h: 'Source address', cell: (r) => <List v={r.src} neg={r.negSrc} /> }, { h: 'Destination zone', cell: (r, c) => <Zones ctx={c} v={r.to} /> },
      { h: 'Destination address', cell: (r) => <List v={r.dst} neg={r.negDst} /> }, { h: 'URL category', cell: (r) => <List v={r.url} /> }, { h: 'Action', cell: (r) => <Action value={r.action} /> },
    ],
    make: () => ({ ...decRule('', { from: [] }), id: uid('d') }),
    check: (r) => ({ from: !r.from.length && tr`Pick a zone` }),
    tabs: [{ id: 'g', label: 'Rule', fields: [
      name, { k: 'action', type: 'select', label: 'Action', options: () => ['decrypt', 'no-decrypt'] },
      { k: 'from', type: 'members', label: 'Source zone', options: opt.zones }, { k: 'to', type: 'members', label: 'Destination zone', any: true, options: opt.zones },
      { k: 'src', type: 'members', label: 'Source address', any: true, options: opt.addresses, literal: isAddress, full: true }, { k: 'dst', type: 'members', label: 'Destination address', any: true, options: opt.addresses, literal: isAddress, full: true },
      { k: 'url', type: 'members', label: 'URL category', any: true, options: opt.urls, create: 'urlCats', full: true },
    ] }],
  },

  addresses: {
    coll: 'addresses', title: 'Addresses', singular: 'address', scope: 'object', intro: tr`Names for hosts, networks, ranges and domain names.`,
    columns: [{ h: 'Type', cell: (o) => o.type, low: true }, { h: 'Address', cell: (o) => <span class="mono">{o.value}</span> }, { h: 'Tags', cell: (o, c) => <span class="row-tags">{tagsCell(c, o.tags)}</span> }, { h: 'Description', cell: (o) => o.desc, low: true }, where],
    make: () => ({ type: 'ip-netmask', value: '', tags: [], desc: '' }),
    check: (o) => ({ value: o.type === 'ip-netmask' ? !(isIp(o.value) || isCidr(o.value)) && tr`For example 10.10.70.0/24 or 10.10.70.25` : o.type === 'ip-range' ? !isRange(o.value) && tr`For example 10.0.0.10-10.0.0.20` : !/^[a-z0-9.-]+\.[a-z]+$/i.test(o.value) && tr`For example www.example.com` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'type', type: 'select', label: 'Type', options: () => [{ value: 'ip-netmask', label: 'IP netmask' }, { value: 'ip-range', label: 'IP range' }, { value: 'fqdn', label: 'FQDN' }] }, { k: 'value', type: 'text', label: 'Address' }, { k: 'tags', type: 'members', label: 'Tags', options: opt.tags, full: true }, desc] }],
  },
  addressGroups: {
    coll: 'addressGroups', title: 'Address Groups', singular: 'address group', scope: 'object', intro: tr`Static groups list members. Dynamic groups collect every address that carries the right tags.`,
    columns: [{ h: 'Type', cell: (o) => o.type }, { h: 'Members', cell: (o, c) => <List v={groupMembers(c.cfg, o.loc === 'shared' ? c.vsys : o.loc, o)} /> }, { h: 'Filter', cell: (o) => (o.type === 'dynamic' ? <span class="mono">{o.filter}</span> : <span class="muted">none</span>), low: true }, where],
    make: () => ({ type: 'static', members: [], filter: '', desc: '' }),
    check: (o) => ({ members: o.type === 'static' && !o.members.length && tr`Add at least one member`, filter: o.type === 'dynamic' && !o.filter && tr`Write a tag filter` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'type', type: 'seg', label: 'Type', full: true, options: () => [{ value: 'static', label: 'Static' }, { value: 'dynamic', label: 'Dynamic' }] }, { k: 'members', type: 'members', label: 'Members', options: opt.addresses, create: 'addresses', full: true, when: (o) => o.type === 'static' }, { k: 'filter', type: 'text', label: 'Match', full: true, hint: tr`Tags with and / or, for example 'prod' and 'admin'`, when: (o) => o.type === 'dynamic' }, desc] }],
  },
  edls: {
    coll: 'edls', title: 'External Dynamic Lists', singular: 'dynamic list', scope: 'object', intro: tr`Address lists that a feed keeps up to date. Use them in rules like an address.`,
    columns: [{ h: 'Source', cell: (o) => <span class="mono">{o.url}</span> }, { h: 'Entries', cell: (o) => <List v={o.entries} /> }, { h: 'Description', cell: (o) => o.desc, low: true }],
    make: () => ({ url: 'https://', entries: [], desc: '' }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'url', type: 'text', label: 'Source URL', full: true }, { k: 'entries', type: 'members', label: tr`Entries (what the feed returns in this lab)`, options: () => [], literal: isAddress, full: true }, desc] }],
  },
  apps: {
    coll: 'apps', title: 'Applications', singular: 'custom application', scope: 'object', intro: tr`Custom applications first, then the built-in App-ID catalogue used by the simulator.`,
    extra: ({ cfg, vsys }) => allApps(cfg, vsys).filter((a) => !a.loc).map((a) => ({ ...a, locked: true })),
    columns: [{ h: 'Category', cell: (o) => o.category }, { h: 'Risk', cell: (o) => o.risk, num: true }, { h: 'Default ports', cell: (o) => <span class="mono">{(o.ports || []).join(', ') || 'none'}</span> }, { h: 'Needs', cell: (o) => (o.needs || []).join(', '), low: true }, { h: 'Location', cell: (o) => (o.locked ? 'Built in' : o.loc === 'shared' ? 'Shared' : o.loc), low: true }],
    make: () => ({ category: 'business-systems', risk: 2, ports: ['tcp/8443'], desc: '' }),
    check: (o) => ({ ports: o.ports.some((p) => !/^(tcp|udp|icmp)\/\d+$/.test(p)) && tr`Write ports as tcp/8443` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'category', type: 'select', label: 'Category', options: () => APP_CATEGORIES }, { k: 'risk', type: 'select', label: 'Risk', options: () => ['1', '2', '3', '4', '5'] }, { k: 'ports', type: 'csv', label: 'Default ports', full: true, hint: tr`For example tcp/8443, udp/8443` }, desc] }],
  },
  appGroups: {
    coll: 'appGroups', title: 'Application Groups', singular: 'application group', scope: 'object', intro: tr`A fixed list of applications under one name.`,
    columns: [{ h: 'Members', cell: (o) => <List v={o.members} /> }, where], make: () => ({ members: [] }), check: (o) => ({ members: !o.members.length && tr`Add at least one application` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'members', type: 'members', label: 'Applications', options: opt.apps, full: true }] }],
  },
  appFilters: {
    coll: 'appFilters', title: 'Application Filters', singular: 'application filter', scope: 'object', intro: tr`Picks applications by category and risk, new ones included.`,
    columns: [{ h: 'Categories', cell: (o) => <List v={o.categories.length ? o.categories : ['any']} /> }, { h: 'Risk', cell: (o) => o.risks.join(', ') || 'any' }, { h: 'Matches now', cell: (o, c) => allApps(c.cfg, c.vsys).filter((a) => (!o.categories.length || o.categories.includes(a.category)) && (!o.risks.length || o.risks.includes(String(a.risk)))).length, num: true }, where],
    make: () => ({ categories: [], risks: [] }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'categories', type: 'members', any: false, label: 'Categories', options: () => APP_CATEGORIES.map((value) => ({ value })), full: true }, { k: 'risks', type: 'checks', label: 'Risk', full: true, options: () => ['1', '2', '3', '4', '5'] }] }],
  },
  services: {
    coll: 'services', title: 'Services', singular: 'service', scope: 'object', intro: tr`Ports. Use them when an application does not run on its default port.`,
    extra: () => PREDEFINED_SERVICES.map((s) => ({ ...s, locked: true })),
    columns: [{ h: 'Protocol', cell: (o) => o.proto }, { h: 'Destination port', cell: (o) => <span class="mono">{o.port}</span> }, { h: 'Location', cell: (o) => ({ predefined: 'Predefined', shared: 'Shared' }[o.loc] || o.loc), low: true }],
    make: () => ({ proto: 'tcp', port: '', desc: '' }), check: (o) => ({ port: !/^\d+(-\d+)?(\s*,\s*\d+(-\d+)?)*$/.test(String(o.port)) && tr`For example 2222 or 8000-8100` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'proto', type: 'select', label: 'Protocol', options: () => ['tcp', 'udp'] }, { k: 'port', type: 'text', label: 'Destination port', hint: tr`A port, a range or a list.` }, desc] }],
  },
  serviceGroups: {
    coll: 'serviceGroups', title: 'Service Groups', singular: 'service group', scope: 'object', intro: tr`Several services under one name.`,
    columns: [{ h: 'Members', cell: (o) => <List v={o.members} /> }, where], make: () => ({ members: [] }), check: (o) => ({ members: !o.members.length && tr`Add at least one service` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'members', type: 'members', label: 'Services', options: opt.portServices, create: 'services', full: true }] }],
  },
  tags: {
    coll: 'tags', title: 'Tags', singular: 'tag', scope: 'object', intro: tr`Labels for rules and addresses. Dynamic address groups are built from them.`,
    columns: [{ h: 'Looks like', cell: (o) => <Tag name={o.name} color={o.color} /> }, { h: 'Description', cell: (o) => o.desc }, where], make: () => ({ color: 'blue', desc: '' }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'color', type: 'color', label: 'Colour', full: true }, desc] }],
  },
  urlCats: {
    coll: 'urlCats', title: 'URL Category', singular: 'URL category', scope: 'object', intro: tr`Your own lists of websites. Put one in a security rule to allow only those sites, or in a deny rule to block them.`,
    columns: [{ h: 'Sites', cell: (o) => <List v={o.entries} /> }, { h: 'Used in', cell: (o, c) => <List v={c.cfg.vsys.flatMap((v) => c.cfg.security[v.id].filter((r) => r.url.includes(o.name)).map((r) => `${r.name} (${v.id})`))} /> }, { h: 'Description', cell: (o) => o.desc, low: true }, where],
    make: () => ({ entries: [], desc: '' }), check: (o) => ({ entries: !o.entries.length && tr`Add at least one site` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'entries', type: 'members', label: 'Sites', full: true, literal: isSite, placeholder: 'github.com', hint: tr`github.com is that name only. *.github.com is everything under it. Add both to cover a site completely.`, options: ({ lab }) => lab.hosts.filter((h) => h.fqdn).map((h) => ({ value: h.fqdn, note: h.category })) }, desc] }],
  },
  schedules: {
    coll: 'schedules', title: 'Schedules', singular: 'schedule', scope: 'object', intro: tr`A rule with a schedule only matches during these hours, using the clock of this computer.`,
    columns: [{ h: 'Days', cell: (o) => o.days.join(', ') }, { h: 'Hours', cell: (o) => <span class="mono">{o.start} to {o.end}</span> }, where], make: () => ({ days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '18:00' }), check: (o) => ({ end: o.end <= o.start && tr`The end is before the start` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'days', type: 'checks', label: 'Days', full: true, options: () => ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] }, { k: 'start', type: 'time', label: 'From' }, { k: 'end', type: 'time', label: 'To' }] }],
  },
  avProfiles: {
    coll: 'avProfiles', title: 'Antivirus', singular: 'antivirus profile', scope: 'object', intro: tr`What to do when a file contains a known virus, per protocol.`,
    columns: ['http', 'smtp', 'ftp', 'smb'].map((d) => ({ h: d.toUpperCase(), cell: (o) => <Action value={o.decoders[d]} /> })).concat(where),
    make: () => ({ decoders: { http: 'reset-both', smtp: 'reset-both', ftp: 'reset-both', smb: 'reset-both' } }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, ...['http', 'smtp', 'ftp', 'smb'].map((d) => ({ k: `decoders.${d}`, type: 'select', label: d.toUpperCase(), options: () => THREAT_ACTIONS }))] }],
  },
  spyProfiles: threatProfile('Anti-Spyware', 'anti-spyware profile', 'spyProfiles', tr`Stops infected machines that call home.`),
  vulnProfiles: threatProfile('Vulnerability Protection', 'vulnerability profile', 'vulnProfiles', tr`Stops exploit attempts against clients and servers.`),
  urlProfiles: {
    coll: 'urlProfiles', title: 'URL Filtering', singular: 'URL filtering profile', scope: 'object', intro: tr`An action per website category. Categories work even when the page is encrypted.`,
    columns: [{ h: 'Blocked', cell: (o) => <List v={Object.keys(o.categories).filter((k) => o.categories[k] === 'block')} /> }, { h: 'Alert', cell: (o) => <List v={Object.keys(o.categories).filter((k) => o.categories[k] === 'alert')} /> }, where],
    make: () => ({ categories: { malware: 'block', phishing: 'block', 'command-and-control': 'block' } }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'categories', type: 'urlmap', full: true }] }],
  },
  fileProfiles: {
    coll: 'fileProfiles', title: 'File Blocking', singular: 'file blocking profile', scope: 'object', intro: tr`Blocks file types, whatever they contain.`,
    columns: [{ h: 'Blocked types', cell: (o) => o.block.join(', ') || <span class="muted">none</span> }, where], make: () => ({ block: ['exe'] }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, { k: 'block', type: 'checks', label: tr`Block these types`, full: true, options: () => ['exe', 'dll', 'zip', 'pdf', 'doc'] }] }],
  },
  profileGroups: {
    coll: 'profileGroups', title: 'Security Profile Groups', singular: 'profile group', scope: 'object', intro: tr`One name for a set of profiles, ready to attach to a rule.`,
    columns: [['av', 'Antivirus'], ['spy', 'Anti-spyware'], ['vuln', 'Vulnerability'], ['url', 'URL filtering'], ['file', 'File blocking']].map(([k, h]) => ({ h, cell: (o) => o[k] || <span class="muted">none</span> })),
    make: () => ({ av: '', spy: '', vuln: '', url: '', file: '' }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, loc, ...[['av', 'Antivirus', 'avProfiles'], ['spy', 'Anti-spyware', 'spyProfiles'], ['vuln', 'Vulnerability protection', 'vulnProfiles'], ['url', 'URL filtering', 'urlProfiles'], ['file', 'File blocking', 'fileProfiles']].map(([k, label, c]) => ({ k, type: 'select', label, options: opt.named(c) }))] }],
  },

  interfaces: {
    coll: 'interfaces', title: 'Interfaces', singular: 'interface', scope: 'global', addLabel: 'Add subinterface',
    intro: tr`A VLAN reaches the firewall through a subinterface. It needs a zone and a virtual router before traffic can pass.`,
    sort: (l) => [...l].sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true })),
    indent: (o) => /^ethernet.*\./.test(o.name),
    columns: [
      { h: 'Link', cell: (o) => <span class={`act ${o.up !== false ? 'ok' : ''}`}><i class="dot" />{o.up !== false ? 'up' : 'down'}</span>, low: true },
      { h: 'VLAN tag', cell: (o, c) => (o.tag ? <span>{o.tag} <span class="muted">{c.lab.vlans.find((v) => String(v.tag) === String(o.tag))?.name}</span></span> : <span class="muted">untagged</span>) },
      { h: 'IP address', cell: (o) => (o.ip ? <span class="mono">{o.ip}</span> : <span class="muted">none</span>) },
      { h: 'Virtual system', cell: (o) => o.vsys, low: true },
      { h: 'Security zone', cell: (o, c) => (o.zone ? <Zone name={o.zone} color={zoneColor(c.cfg, o.vsys, o.zone)} /> : <span class="muted">none</span>) },
      { h: 'Virtual router', cell: (o) => o.vr || <span class="muted">none</span> },
      { h: 'Mgmt profile', cell: (o) => o.mgmt || <span class="muted">none</span>, low: true }, { h: 'Comment', cell: (o) => o.desc, low: true },
    ],
    make: ({ vsys }) => {
      const parent = { vsys1: 'ethernet1/2', vsys2: 'ethernet1/3', vsys3: 'ethernet1/4' }[vsys] || 'ethernet1/2';
      return { name: `${parent}.`, parent, kind: 'layer3', tag: '', ip: '', vsys, zone: '', vr: { vsys1: 'vr-corp', vsys2: 'vr-edge', vsys3: 'vr-dc' }[vsys] || '', mgmt: '', up: true, desc: '' };
    },
    fix: (o) => {
      const { parent, ...x } = o;
      return parent && parent !== 'other' ? { ...x, name: `${parent}.${x.tag}` } : x;
    },
    check: (o, { cfg, isNew }) => ({
      name: o.parent === 'other' && !/^(ethernet1\/\d+|loopback\.\d+|tunnel\.\d+|ae\d+)(\.\d+)?$/.test(o.name) && tr`For example loopback.1 or tunnel.2`,
      tag: ((isNew && o.parent !== 'other') || (o.tag && !isNew)) && !(Number(o.tag) >= 1 && Number(o.tag) <= 4094) ? tr`A VLAN tag between 1 and 4094` : isNew && o.parent !== 'other' && cfg.interfaces.some((i) => i.name === `${o.parent}.${o.tag}`) && tr`${o.parent}.${o.tag} already exists`,
      ip: o.ip && !isCidr(o.ip) && tr`Address with mask, for example 10.10.70.1/24`,
    }),
    tabs: [{ id: 'g', label: 'Config', fields: [
      { k: 'parent', type: 'select', label: 'Parent interface', options: ({ cfg }) => [...cfg.interfaces.filter((i) => /^ethernet1\/\d+$/.test(i.name)).map((i) => ({ value: i.name, label: `${i.name}${i.desc ? ` (${i.desc})` : ''}` })), { value: 'other', label: 'Loopback or tunnel' }], when: (o, c) => c.isNew },
      { k: 'name', type: 'text', label: 'Interface name', when: (o, c) => c.isNew && o.parent === 'other' },
      { k: 'tag', type: 'text', label: 'VLAN tag', when: (o, c) => (c.isNew ? o.parent !== 'other' : /^(ethernet|ae).*\./.test(o.name)) },
      { k: 'vsys', type: 'select', label: 'Virtual system', options: ({ cfg }) => cfg.vsys.map((v) => ({ value: v.id, label: `${v.id} ${v.name}` })) },
      { k: 'zone', type: 'members', single: true, label: 'Security zone', options: ({ cfg }, o) => opt.zones({ cfg, vsys: o.vsys }), create: 'zones' },
      { k: 'vr', type: 'select', label: 'Virtual router', options: ({ cfg }) => [{ value: '', label: 'None' }, ...cfg.vrs.map((v) => v.name)] },
      { k: 'ip', type: 'text', label: 'IPv4 address', hint: tr`With the mask, for example 10.10.70.1/24` },
      { k: 'mgmt', type: 'select', label: 'Management profile', options: ({ cfg }) => [{ value: '', label: 'None' }, ...cfg.mgmtProfiles.map((v) => v.name)] },
      { k: 'up', type: 'check', label: 'Link up' }, desc,
    ] }],
  },
  zones: {
    coll: 'zones', title: 'Zones', singular: 'zone', scope: 'vsys', intro: tr`Zones are what policies talk about. An interface belongs to exactly one.`,
    columns: [{ h: 'Looks like', cell: (o) => <Zone name={o.name} color={o.color} /> }, { h: 'Type', cell: (o) => o.type, low: true }, { h: 'Interfaces', cell: (o, c) => <List v={c.cfg.interfaces.filter((i) => i.vsys === o.vsys && i.zone === o.name).map((i) => `${i.name} ${i.ip}`)} /> }, { h: 'User-ID', cell: (o) => yes(o.userId) }],
    make: ({ vsys }) => ({ vsys, color: 'pink', userId: false, type: 'layer3' }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [name, { k: 'userId', type: 'check', label: tr`Enable User-ID in this zone` }, { k: 'color', type: 'color', label: 'Colour', full: true }] }],
  },
  vrs: {
    coll: 'vrs', title: 'Virtual Routers', singular: 'virtual router', scope: 'global', intro: tr`One routing table per vsys here. The three of them meet in VLAN 900, interco_vsys.`,
    columns: [{ h: 'Interfaces', cell: (o, c) => <List v={c.cfg.interfaces.filter((i) => i.vr === o.name && i.ip).map((i) => i.name)} /> }, { h: 'Static routes', cell: (o) => <span class="stack">{o.routes.map((r) => <span key={r.name}><span class="mono">{r.dest}</span> <span class="muted">{r.nhType === 'discard' ? 'discard' : `via ${r.nextHop}`}</span></span>)}</span> }],
    make: () => ({ routes: [] }), check: (o) => ({ routes: o.routes.some((r) => !r.name || !isCidr(r.dest) || (r.nhType === 'ip' && !isIp(r.nextHop))) && tr`Every route needs a name, a network like 10.30.0.0/16 and a next hop` }),
    tabs: [{ id: 'routes', label: 'Static routes', fields: [name, { k: 'routes', type: 'routes', full: true }] }, { id: 'fib', label: 'Runtime table', fields: [{ k: 'fib', type: 'fib', full: true }] }],
  },
  mgmtProfiles: {
    coll: 'mgmtProfiles', title: 'Interface Mgmt', singular: 'management profile', scope: 'global', intro: tr`Decides which services an interface itself answers.`,
    columns: [{ h: 'Services', cell: (o) => ['ping', 'ssh', 'https', 'http', 'telnet', 'snmp'].filter((k) => o[k]).join(', ') || <span class="muted">none</span> }, { h: 'Permitted addresses', cell: (o) => <List v={o.permitted.length ? o.permitted : ['any']} /> }, { h: 'Used by', cell: (o, c) => <List v={c.cfg.interfaces.filter((i) => i.mgmt === o.name).map((i) => i.name)} /> }],
    make: () => ({ ping: true, ssh: false, https: false, http: false, telnet: false, snmp: false, permitted: [] }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [{ ...name, full: true }, ...['ping', 'ssh', 'https', 'http', 'telnet', 'snmp'].map((k) => ({ k, type: 'check', label: k })), { k: 'permitted', type: 'members', any: false, label: 'Permitted addresses', hint: tr`Empty means everyone.`, options: () => [], literal: isAddress, full: true }] }],
  },
  userGroups: {
    coll: 'userGroups', title: 'User Groups', singular: 'user group', scope: 'global', intro: tr`Group mapping from the directory. Usable as source user in security rules.`,
    columns: [{ h: 'Members', cell: (o) => <List v={o.members} /> }], make: () => ({ members: [] }), check: () => ({}),
    tabs: [{ id: 'g', label: 'General', fields: [{ ...name, full: true }, { k: 'members', type: 'members', label: 'Users', options: opt.people, full: true }] }],
  },
  vsys: {
    coll: 'vsys', title: 'Virtual Systems', singular: 'virtual system', scope: 'global', fixed: true, intro: tr`Three firewalls in one box. Each has its own zones and rulebases.`,
    columns: [{ h: 'ID', cell: (o) => o.id }, { h: 'Zones', cell: (o, c) => c.cfg.zones.filter((z) => z.vsys === o.id).length, num: true }, { h: 'Interfaces', cell: (o, c) => c.cfg.interfaces.filter((z) => z.vsys === o.id && z.ip).length, num: true }, { h: 'Description', cell: (o) => o.desc }],
    make: () => ({}), check: () => ({}), tabs: [{ id: 'g', label: 'General', fields: [{ ...name, full: true }, desc] }],
  },

  hosts: {
    coll: 'hosts', title: 'Hosts', singular: 'host', scope: 'lab', intro: tr`The machines around the firewall. They are not firewall config, so changes apply at once.`,
    columns: [
      { h: 'IP address', cell: (o) => <span class="mono">{o.ip}{o.internet ? '' : `/${o.prefix}`}</span> }, { h: 'Gateway', cell: (o) => <span class="mono">{o.gw}</span> }, { h: 'Connected to', cell: (o, c) => segmentLabel(o.segment, c.lab) },
      { h: 'User', cell: (o) => o.user, low: true }, { h: 'Listens on', cell: (o) => <List v={o.services.map((s) => `${s.app} ${s.proto}/${s.port}`)} /> }, { h: 'Category', cell: (o) => o.category, low: true },
    ],
    make: () => ({ id: uid('h'), kind: 'server', ip: '', prefix: 24, gw: '', segment: 'vlan:20', user: '', services: [], fqdn: '', category: '' }),
    fix: (o) => ({ ...o, prefix: Number(o.prefix), internet: o.segment === 'internet' || undefined, gw: o.segment === 'internet' ? '' : o.gw }),
    check: (o, { lab, item }) => ({
      ip: !isIp(o.ip) ? tr`For example 10.10.70.25` : lab.hosts.some((h) => h.ip === o.ip && h.id !== item?.id) && tr`Another host has this address`,
      gw: o.segment !== 'internet' && !!o.gw && !isIp(o.gw) && tr`Not an address`,
    }),
    warn: (o, { cfg }) => {
      if (o.segment === 'internet' || !isIp(o.ip)) return '';
      const i = cfg.interfaces.find((x) => x.ip && (x.tag ? `vlan:${x.tag}` : `port:${x.name}`) === o.segment);
      if (!i) return tr`No firewall interface exists on this segment yet.`;
      if (!inCidr(o.ip, network(i.ip))) return tr`The firewall interface on this segment is ${i.ip}. This address is outside of it.`;
      return '';
    },
    tabs: [{ id: 'g', label: 'Host', fields: [
      name, { k: 'kind', type: 'select', label: 'Kind', options: () => ['server', 'pc', 'phone', 'printer'] },
      { k: 'segment', type: 'select', label: 'Connected to', options: opt.segments, full: true },
      { k: 'ip', type: 'text', label: 'IP address' }, { k: 'prefix', type: 'text', label: 'Mask length', when: (o) => o.segment !== 'internet' }, { k: 'gw', type: 'text', label: 'Default gateway', when: (o) => o.segment !== 'internet' }, { k: 'user', type: 'text', label: 'Logged in user', when: (o) => o.segment !== 'internet' },
      { k: 'fqdn', type: 'text', label: 'Domain name' }, { k: 'category', type: 'select', label: 'URL category', options: () => [{ value: '', label: 'None' }, ...URL_CATEGORIES] },
      { k: 'services', type: 'listeners', label: 'Listens on', full: true },
    ] }],
  },
  vlans: {
    coll: 'vlans', title: 'VLANs', singular: 'VLAN', scope: 'lab', intro: tr`VLANs that exist on the core switch. The firewall joins one when a subinterface uses its tag.`,
    columns: [{ h: 'Tag', cell: (o) => o.tag, num: true }, { h: 'Firewall interfaces', cell: (o, c) => <List v={c.cfg.interfaces.filter((i) => String(i.tag) === String(o.tag)).map((i) => `${i.name} (${i.vsys})`)} /> }, { h: 'Hosts', cell: (o, c) => <List v={c.lab.hosts.filter((h) => h.segment === `vlan:${o.tag}`).map((h) => h.name)} /> }],
    make: () => ({ tag: '' }), fix: (o) => ({ ...o, tag: Number(o.tag) }), check: (o, { lab, item }) => ({ tag: !(Number(o.tag) >= 1 && Number(o.tag) <= 4094) ? tr`Between 1 and 4094` : lab.vlans.some((v) => v.tag === Number(o.tag) && v.tag !== item?.tag) && tr`This tag exists already` }),
    tabs: [{ id: 'g', label: 'General', fields: [name, { k: 'tag', type: 'text', label: 'Tag' }] }],
  },
};

export const fibRows = (cfg, vr) => routeTable(cfg, vr);
