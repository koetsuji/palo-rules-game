// Best practice check: rules that work and that an auditor would still circle in red.
import { expandApps, find } from './resolve.js';
import { isPrivate } from './ip.js';
import { validate, references } from './config.js';

const RANK = { high: 0, medium: 1, low: 2 };

export function practice(cfg) {
  const out = [];
  const add = (sev, page, vsys, name, title, why) => out.push({ sev, page, vsys, name, title, why, key: `${page}/${vsys}/${name}/${title}` });
  const outside = (v, z) => cfg.interfaces.some((i) => i.vsys === v && i.zone === z && i.ip && !isPrivate(i.ip.split('/')[0]));

  cfg.vsys.forEach(({ id: v }) => {
    (cfg.security[v] || []).forEach((r) => {
      const S = (sev, title, why) => add(sev, 'security', v, r.name, title, why);
      if (r.disabled) return S('low', 'Disabled rule left behind', 'Delete it, or write in the description why it stays.');
      if (r.tags.includes('temporary')) S('medium', 'Temporary rule still active', 'Temporary rules need an end date. A schedule can enforce it.');
      if (r.action !== 'allow') return undefined;
      const apps = expandApps(cfg, v, r.app);
      const anyApp = r.app.includes('any');
      if (anyApp && r.service.includes('any')) S('high', 'Any application on any port', 'This is a router, not a firewall. Name the applications.');
      else if (anyApp) S('medium', 'Any application', 'The port alone says nothing about what runs on it.');
      else if (r.service.includes('any')) S('medium', 'Known application on any port', 'Use application-default, or a service object for the exception.');
      if (r.from.includes('any') || r.to.includes('any')) S('high', 'Zone set to any', 'A new zone added next year will be covered by this rule too.');
      else if (r.src.includes('any') && r.dst.includes('any')) S('medium', 'No address on either side', 'Limit at least one side to the machines that need it.');
      const toOut = r.to.some((z) => outside(v, z));
      const fromOut = r.from.some((z) => outside(v, z));
      const p = r.profile || {};
      const vuln = p.mode === 'group' ? find(cfg.profileGroups, v, p.group)?.vuln : p.mode === 'profiles' ? p.vuln : '';
      const any = p.mode === 'group' ? !!p.group : p.mode === 'profiles' && ['av', 'spy', 'vuln', 'url', 'file'].some((k) => p[k]);
      if (fromOut && !vuln) S('high', 'Open to the Internet without vulnerability protection', 'Published servers get scanned within minutes. Attach a profile group.');
      else if (toOut && !any) S('medium', 'Internet access without security profiles', 'Nobody looks at the content of these sessions.');
      if (fromOut && apps.some((a) => ['ssh', 'ms-rdp', 'telnet', 'ms-ds-smb'].includes(a))) S('high', 'Admin protocol open to the Internet', 'Put it behind the VPN.');
      if (r.logEnd === false && !r.logStart) S('medium', 'Rule does not log', 'When it goes wrong you will have nothing to look at.');
      return undefined;
    });
    if (!cfg.defaultRules[v]?.inter?.logEnd) add('medium', 'security', v, 'interzone-default', 'Default deny does not log', 'Drops are invisible in this vsys.');
  });
  validate(cfg).warnings.filter((w) => /shadowed/.test(w.text)).forEach((w) => {
    const [v, , name] = w.where.split(' / ');
    add('medium', 'security', v, name, 'Rule never matches', `It ${w.text}.`);
  });
  cfg.interfaces.forEach((i) => {
    const m = i.mgmt && cfg.mgmtProfiles.find((x) => x.name === i.mgmt);
    if (!m) return;
    if (m.telnet || m.http) add('high', 'mgmtProfiles', '', m.name, 'Clear text management', `${i.name} answers ${[m.telnet && 'telnet', m.http && 'http'].filter(Boolean).join(' and ')}.`);
    if ((m.ssh || m.https) && !m.permitted.length) add(i.zone && outside(i.vsys, i.zone) ? 'high' : 'medium', 'mgmtProfiles', '', m.name, 'Firewall administration open to a whole zone', `${i.name} answers ssh or https from anyone in ${i.zone}. Fill in the permitted addresses.`);
  });
  const idle = cfg.addresses.filter((a) => !a.tags?.length && !references(cfg, 'addresses', a).length);
  if (idle.length) add('low', 'addresses', '', idle[0].name, `${idle.length} address ${idle.length === 1 ? 'object is' : 'objects are'} not used`, idle.slice(0, 6).map((a) => a.name).join(', ') + (idle.length > 6 ? ' and others' : ''));
  return out.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
}

// What your own changes added, compared with the firewall you inherited.
export const newFindings = (cfg, base) => {
  const old = new Set(practice(base).map((f) => f.key));
  return practice(cfg).filter((f) => !old.has(f.key) && f.page !== 'addresses');
};
