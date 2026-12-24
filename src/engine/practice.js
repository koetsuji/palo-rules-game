// Best practice check: rules that work and that an auditor would still circle in red.
import { expandApps, find } from './resolve.js';
import { isPrivate } from './ip.js';
import { validate, references } from './config.js';
import { english, tr } from '../i18n.js';

const RANK = { high: 0, medium: 1, low: 2 };

export function practice(cfg) {
  const out = [];
  const add = (sev, page, vsys, name, title, why) => out.push({ sev, page, vsys, name, title, why, key: `${page}/${vsys}/${name}/${english(title)}` });
  const outside = (v, z) => cfg.interfaces.some((i) => i.vsys === v && i.zone === z && i.ip && !isPrivate(i.ip.split('/')[0]));

  cfg.vsys.forEach(({ id: v }) => {
    (cfg.security[v] || []).forEach((r) => {
      const S = (sev, title, why) => add(sev, 'security', v, r.name, title, why);
      if (r.disabled) return S('low', tr`Disabled rule left behind`, tr`Delete it, or write in the description why it stays.`);
      if (r.tags.includes('temporary')) S('medium', tr`Temporary rule still active`, tr`Temporary rules need an end date. A schedule can enforce it.`);
      if (r.action !== 'allow') return undefined;
      const apps = expandApps(cfg, v, r.app);
      const anyApp = r.app.includes('any');
      if (anyApp && r.service.includes('any')) S('high', tr`Any application on any port`, tr`This is a router, not a firewall. Name the applications.`);
      else if (anyApp) S('medium', tr`Any application`, tr`The port alone says nothing about what runs on it.`);
      else if (r.service.includes('any')) S('medium', tr`Known application on any port`, tr`Use application-default, or a service object for the exception.`);
      if (r.from.includes('any') || r.to.includes('any')) S('high', tr`Zone set to any`, tr`A new zone added next year will be covered by this rule too.`);
      else if (r.src.includes('any') && r.dst.includes('any')) S('medium', tr`No address on either side`, tr`Limit at least one side to the machines that need it.`);
      const toOut = r.to.some((z) => outside(v, z));
      const fromOut = r.from.some((z) => outside(v, z));
      const p = r.profile || {};
      const vuln = p.mode === 'group' ? find(cfg.profileGroups, v, p.group)?.vuln : p.mode === 'profiles' ? p.vuln : '';
      const any = p.mode === 'group' ? !!p.group : p.mode === 'profiles' && ['av', 'spy', 'vuln', 'url', 'file'].some((k) => p[k]);
      if (fromOut && !vuln) S('high', tr`Open to the Internet without vulnerability protection`, tr`Published servers get scanned within minutes. Attach a profile group.`);
      else if (toOut && !any) S('medium', tr`Internet access without security profiles`, tr`Nobody looks at the content of these sessions.`);
      if (fromOut && apps.some((a) => ['ssh', 'ms-rdp', 'telnet', 'ms-ds-smb'].includes(a))) S('high', tr`Admin protocol open to the Internet`, tr`Put it behind the VPN.`);
      if (r.logEnd === false && !r.logStart) S('medium', tr`Rule does not log`, tr`When it goes wrong you will have nothing to look at.`);
      return undefined;
    });
    if (!cfg.defaultRules[v]?.inter?.logEnd) add('medium', 'security', v, 'interzone-default', tr`Default deny does not log`, tr`Drops are invisible in this vsys.`);
  });
  validate(cfg).warnings.filter((w) => w.kind === 'shadow').forEach((w) => {
    const [v, , name] = w.where.split(' / ');
    add('medium', 'security', v, name, tr`Rule never matches`, tr`It ${w.text}.`);
  });
  cfg.interfaces.forEach((i) => {
    const m = i.mgmt && cfg.mgmtProfiles.find((x) => x.name === i.mgmt);
    if (!m) return;
    if (m.telnet || m.http) add('high', 'mgmtProfiles', '', m.name, tr`Clear text management`, tr`${i.name} answers ${[m.telnet && 'telnet', m.http && 'http'].filter(Boolean).join(tr` and `)}.`);
    if ((m.ssh || m.https) && !m.permitted.length) add(i.zone && outside(i.vsys, i.zone) ? 'high' : 'medium', 'mgmtProfiles', '', m.name, tr`Firewall administration open to a whole zone`, tr`${i.name} answers ssh or https from anyone in ${i.zone}. Fill in the permitted addresses.`);
  });
  const idle = cfg.addresses.filter((a) => !a.tags?.length && !references(cfg, 'addresses', a).length);
  if (idle.length) add('low', 'addresses', '', idle[0].name, idle.length === 1 ? tr`An address object is not used` : tr`${idle.length} address objects are not used`, idle.slice(0, 6).map((a) => a.name).join(', ') + (idle.length > 6 ? tr` and others` : ''));
  return out.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
}

// What your own changes added, compared with the firewall you inherited.
export const newFindings = (cfg, base) => {
  const old = new Set(practice(base).map((f) => f.key));
  return practice(cfg).filter((f) => !old.has(f.key) && f.page !== 'addresses');
};
