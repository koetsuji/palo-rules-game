// Northpier Logistics: an invented company with believable problems.
// All public addresses are from the documentation ranges (RFC 5737).

let k = 0;
const id = (p) => `${p}-${++k}`;

export const secRule = (name, o = {}) => ({
  id: id('sec'), name, type: 'universal', desc: '', tags: [], disabled: false,
  from: ['any'], src: ['any'], negSrc: false, user: ['any'],
  to: ['any'], dst: ['any'], negDst: false,
  app: ['any'], service: ['application-default'], url: ['any'],
  action: 'allow', profile: { mode: 'none', group: '', av: '', spy: '', vuln: '', url: '', file: '' },
  logStart: false, logEnd: true, schedule: 'none', ...o,
});

export const natRule = (name, o = {}) => ({
  id: id('nat'), name, desc: '', tags: [], disabled: false,
  from: ['any'], to: '', toIf: 'any', service: 'any', src: ['any'], dst: ['any'],
  sType: 'none', sAddrType: 'interface', sIf: '', sAddr: [], biDir: false,
  dType: 'none', dAddr: '', dPort: '', ...o,
});

export const pbfRule = (name, o = {}) => ({
  id: id('pbf'), name, desc: '', tags: [], disabled: false, from: ['any'], src: ['any'], dst: ['any'], service: 'any',
  action: 'forward', egress: '', nextHop: '', ...o,
});

export const decRule = (name, o = {}) => ({
  id: id('dec'), name, desc: '', tags: [], disabled: false, from: ['any'], src: ['any'], negSrc: false,
  to: ['any'], dst: ['any'], negDst: false, url: ['any'], action: 'decrypt', kind: 'ssl-forward-proxy', ...o,
});

const addr = (loc, name, value, tags = [], desc = '') => ({
  name, loc, type: value.includes('-') ? 'ip-range' : /[a-z]/.test(value) ? 'fqdn' : 'ip-netmask', value, tags, desc,
});

const iface = (name, o) => ({ name, kind: 'layer3', tag: '', ip: '', vsys: '', zone: '', vr: '', mgmt: '', up: true, desc: '', ...o });
const route = (name, dest, nextHop, o = {}) => ({ name, dest, nhType: 'ip', nextHop, iface: '', metric: 10, ...o });

const sev = (critical, high, medium, low, informational) => ({ critical, high, medium, low, informational });

export function baseConfig() {
  k = 0;
  return {
    hostname: 'FW-NORTHPIER-01',
    vsys: [
      { id: 'vsys1', name: 'CORP', desc: 'Offices, admin network, infrastructure servers' },
      { id: 'vsys2', name: 'EDGE', desc: 'Internet, DMZ, remote access' },
      { id: 'vsys3', name: 'DATACENTER', desc: 'Applications, databases, backup' },
    ],
    zones: [
      ['vsys1', 'Management', 'purple', true], ['vsys1', 'Office-Trust', 'green', true], ['vsys1', 'Printers', 'teal'], ['vsys1', 'Guest-WiFi', 'amber'], ['vsys1', 'Servers-Infra', 'blue'], ['vsys1', 'Interco_Vsys', 'gray'],
      ['vsys2', 'Untrust', 'red'], ['vsys2', 'DMZ', 'amber'], ['vsys2', 'VPN-Users', 'pink', true], ['vsys2', 'Interco_Vsys', 'gray'],
      ['vsys3', 'App-Prod', 'blue'], ['vsys3', 'Database', 'purple'], ['vsys3', 'Backup', 'teal'], ['vsys3', 'UAT', 'green'], ['vsys3', 'Interco_Vsys', 'gray'],
    ].map(([vsys, name, color, userId = false]) => ({ vsys, name, color, userId, type: 'layer3' })),
    interfaces: [
      iface('ethernet1/1', { ip: '203.0.113.2/28', vsys: 'vsys2', zone: 'Untrust', vr: 'vr-edge', desc: 'Internet provider' }),
      iface('ethernet1/2', { vsys: 'vsys1', desc: 'Trunk to core switch, CORP' }),
      iface('ethernet1/2.10', { tag: '10', ip: '10.10.10.1/24', vsys: 'vsys1', zone: 'Management', vr: 'vr-corp' }),
      iface('ethernet1/2.20', { tag: '20', ip: '10.10.20.1/24', vsys: 'vsys1', zone: 'Office-Trust', vr: 'vr-corp' }),
      iface('ethernet1/2.30', { tag: '30', ip: '10.10.30.1/24', vsys: 'vsys1', zone: 'Printers', vr: 'vr-corp' }),
      iface('ethernet1/2.40', { tag: '40', ip: '172.16.40.1/24', vsys: 'vsys1', zone: 'Guest-WiFi', vr: 'vr-corp' }),
      iface('ethernet1/2.50', { tag: '50', ip: '10.10.50.1/24', vsys: 'vsys1', zone: 'Servers-Infra', vr: 'vr-corp' }),
      iface('ethernet1/2.900', { tag: '900', ip: '10.255.0.1/29', vsys: 'vsys1', zone: 'Interco_Vsys', vr: 'vr-corp', desc: 'Transit between vsys' }),
      iface('ethernet1/3', { vsys: 'vsys2', desc: 'Trunk to core switch, EDGE' }),
      iface('ethernet1/3.60', { tag: '60', ip: '10.20.60.1/24', vsys: 'vsys2', zone: 'DMZ', vr: 'vr-edge' }),
      iface('ethernet1/3.900', { tag: '900', ip: '10.255.0.2/29', vsys: 'vsys2', zone: 'Interco_Vsys', vr: 'vr-edge', desc: 'Transit between vsys' }),
      iface('tunnel.1', { kind: 'tunnel', ip: '10.20.80.1/24', vsys: 'vsys2', zone: 'VPN-Users', vr: 'vr-edge', desc: 'Remote access VPN' }),
      iface('ethernet1/4', { vsys: 'vsys3', desc: 'Trunk to core switch, DATACENTER' }),
      iface('ethernet1/4.110', { tag: '110', ip: '10.30.110.1/24', vsys: 'vsys3', zone: 'App-Prod', vr: 'vr-dc' }),
      iface('ethernet1/4.120', { tag: '120', ip: '10.30.120.1/24', vsys: 'vsys3', zone: 'Database', vr: 'vr-dc' }),
      iface('ethernet1/4.130', { tag: '130', ip: '10.30.130.1/24', vsys: 'vsys3', zone: 'Backup', vr: 'vr-dc' }),
      iface('ethernet1/4.140', { tag: '140', ip: '10.30.140.1/24', vsys: 'vsys3', zone: 'UAT', vr: 'vr-dc' }),
      iface('ethernet1/4.900', { tag: '900', ip: '10.255.0.3/29', vsys: 'vsys3', zone: 'Interco_Vsys', vr: 'vr-dc', desc: 'Transit between vsys' }),
      iface('ethernet1/5', { up: false, vsys: 'vsys1', desc: 'Spare' }),
      iface('ethernet1/6', { up: false, vsys: 'vsys1', desc: 'Spare' }),
    ],
    vrs: [
      { name: 'vr-corp', routes: [
        route('default', '0.0.0.0/0', '10.255.0.2'),
        route('dc-app', '10.30.110.0/24', '10.255.0.3'),
        route('dc-db', '10.30.120.0/24', '10.255.0.3'),
        route('dc-uat', '10.30.140.0/24', '10.255.0.3'),
      ] },
      { name: 'vr-edge', routes: [
        route('default', '0.0.0.0/0', '203.0.113.1'),
        route('corp', '10.10.0.0/16', '10.255.0.1'),
        route('corp-guest', '172.16.40.0/24', '10.255.0.1'),
        route('datacenter', '10.30.0.0/16', '10.255.0.3'),
      ] },
      { name: 'vr-dc', routes: [
        route('default', '0.0.0.0/0', '10.255.0.2'),
        route('corp', '10.10.0.0/16', '10.255.0.1'),
      ] },
    ],
    mgmtProfiles: [
      { name: 'mgmt-full', ping: true, ssh: true, https: true, http: false, telnet: false, snmp: true, permitted: [] },
    ],
    addresses: [
      addr('shared', 'net-mgmt', '10.10.10.0/24'), addr('shared', 'net-office', '10.10.20.0/24'), addr('shared', 'net-printers', '10.10.30.0/24'),
      addr('shared', 'net-guest', '172.16.40.0/24'), addr('shared', 'net-infra', '10.10.50.0/24'), addr('shared', 'net-dmz', '10.20.60.0/24'),
      addr('shared', 'net-vpn', '10.20.80.0/24'), addr('shared', 'net-dc', '10.30.0.0/16'), addr('shared', 'net-interco', '10.255.0.0/29', [], 'VLAN 900 interco_vsys'),
      addr('shared', 'rfc1918-10', '10.0.0.0/8'), addr('shared', 'rfc1918-172', '172.16.0.0/12'), addr('shared', 'rfc1918-192', '192.168.0.0/16'),
      addr('shared', 'adm-jump01', '10.10.10.10', ['admin']), addr('shared', 'mon01', '10.10.10.20', ['admin']),
      addr('shared', 'pc-dev01', '10.10.20.62'), addr('shared', 'prn-floor1', '10.10.30.11'),
      addr('shared', 'dc01', '10.10.50.10', ['infra-server']), addr('shared', 'file01', '10.10.50.20', ['infra-server']), addr('shared', 'wiki01', '10.10.50.30', ['infra-server']), addr('shared', 'ci01', '10.10.50.40', ['infra-server']),
      addr('shared', 'app01', '10.30.110.10', ['prod']), addr('shared', 'db01', '10.30.120.10', ['prod']), addr('shared', 'bkp01', '10.30.130.10'), addr('shared', 'uat01', '10.30.140.10'),
      addr('vsys2', 'web01', '10.20.60.10', ['dmz-server']), addr('vsys2', 'mail01', '10.20.60.25', ['dmz-server']),
      addr('vsys2', 'web01-public', '203.0.113.10', [], 'Public address of www.northpier.example'),
      addr('vsys2', 'fw-public', '203.0.113.2'),
    ],
    addressGroups: [
      { name: 'grp-rfc1918', loc: 'shared', type: 'static', members: ['rfc1918-10', 'rfc1918-172', 'rfc1918-192'], filter: '', desc: 'All private addresses' },
      { name: 'grp-infra-servers', loc: 'shared', type: 'dynamic', members: [], filter: "'infra-server'", desc: 'Filled by tag' },
    ],
    edls: [
      { name: 'edl-known-bad', loc: 'shared', url: 'https://feeds.example.net/bad-ip.txt', entries: ['192.0.2.66', '192.0.2.128/25'], desc: 'Threat feed, refreshed hourly' },
    ],
    apps: [
      { name: 'northpier-wms', loc: 'shared', category: 'business-systems', risk: 2, ports: ['tcp/8443'], desc: 'In-house warehouse application' },
    ],
    appGroups: [
      { name: 'web-access', loc: 'shared', members: ['web-browsing', 'ssl', 'dns'] },
      { name: 'ad-client', loc: 'shared', members: ['dns', 'kerberos', 'ldap', 'ms-ds-smb'] },
    ],
    appFilters: [
      { name: 'risky-apps', loc: 'shared', categories: [], risks: ['5'] },
    ],
    urlCats: [
      { name: 'office-tools', loc: 'shared', entries: ['saas.example.com'], desc: 'Paid subscriptions' },
    ],
    services: [
      { name: 'tcp-8443', loc: 'shared', proto: 'tcp', port: '8443', desc: '' },
    ],
    serviceGroups: [],
    tags: [
      { name: 'temporary', loc: 'shared', color: 'red', desc: 'Must be removed' }, { name: 'admin', loc: 'shared', color: 'purple', desc: '' },
      { name: 'infra-server', loc: 'shared', color: 'blue', desc: '' }, { name: 'dmz-server', loc: 'shared', color: 'amber', desc: '' }, { name: 'prod', loc: 'shared', color: 'teal', desc: '' },
    ],
    schedules: [
      { name: 'office-hours', loc: 'shared', days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '07:00', end: '19:00' },
    ],
    avProfiles: [
      { name: 'av-default', loc: 'shared', decoders: { http: 'alert', smtp: 'alert', ftp: 'alert', smb: 'alert' } },
      { name: 'av-strict', loc: 'shared', decoders: { http: 'reset-both', smtp: 'reset-both', ftp: 'reset-both', smb: 'reset-both' } },
    ],
    spyProfiles: [
      { name: 'spy-default', loc: 'shared', severities: sev('reset-both', 'reset-both', 'alert', 'allow', 'allow') },
      { name: 'spy-strict', loc: 'shared', severities: sev('reset-both', 'reset-both', 'reset-both', 'alert', 'allow') },
    ],
    vulnProfiles: [
      { name: 'vuln-default', loc: 'shared', severities: sev('reset-both', 'reset-both', 'alert', 'allow', 'allow') },
      { name: 'vuln-strict', loc: 'shared', severities: sev('reset-both', 'reset-both', 'reset-both', 'alert', 'allow') },
    ],
    urlProfiles: [
      { name: 'url-corporate', loc: 'shared', categories: { malware: 'block', phishing: 'block', 'command-and-control': 'block', gambling: 'block', adult: 'block', 'social-networking': 'alert' } },
    ],
    fileProfiles: [
      { name: 'file-no-exe', loc: 'shared', block: ['exe'] },
    ],
    profileGroups: [
      { name: 'internet-strict', loc: 'shared', av: 'av-strict', spy: 'spy-strict', vuln: 'vuln-strict', url: 'url-corporate', file: '' },
      { name: 'internal-default', loc: 'shared', av: 'av-default', spy: 'spy-default', vuln: 'vuln-default', url: '', file: '' },
    ],
    userGroups: [
      { name: 'grp-finance', members: ['northpier\\marie', 'northpier\\paul'] },
      { name: 'grp-developers', members: ['northpier\\tom'] },
      { name: 'grp-it-admins', members: ['northpier\\nadia'] },
      { name: 'grp-contractors', members: ['northpier\\ext-kovacs'] },
    ],
    defaultRules: {
      vsys1: { intra: { logEnd: false }, inter: { logEnd: true } },
      vsys2: { intra: { logEnd: false }, inter: { logEnd: true } },
      vsys3: { intra: { logEnd: false }, inter: { logEnd: false } },
    },
    security: {
      vsys1: [
        secRule('Admins-to-Infra', { from: ['Management'], src: ['net-mgmt'], to: ['Servers-Infra'], app: ['ssh', 'ms-rdp', 'ping'], tags: ['admin'] }),
        secRule('Monitoring', { from: ['Management'], src: ['mon01'], to: ['Servers-Infra', 'Printers'], app: ['ping', 'snmp'], tags: ['admin'] }),
        secRule('Office-to-AD', { from: ['Office-Trust'], src: ['net-office'], to: ['Servers-Infra'], dst: ['dc01', 'file01'], app: ['ad-client'] }),
        secRule('TEMP-guest-fix', { from: ['Guest-WiFi'], to: ['any'], app: ['any'], service: ['any'], tags: ['temporary'], desc: 'Opened during the Wi-Fi outage. To be cleaned up.' }),
        secRule('Block-Office-to-DC', { from: ['Office-Trust'], src: ['net-office'], to: ['Interco_Vsys'], dst: ['net-dc'], app: ['any'], service: ['any'], action: 'deny' }),
        secRule('Dev-to-UAT', { from: ['Office-Trust'], src: ['pc-dev01'], to: ['Interco_Vsys'], dst: ['uat01'], app: ['ssh'] }),
        secRule('Office-to-Internet', { from: ['Office-Trust'], src: ['net-office'], to: ['Interco_Vsys'], dst: ['grp-rfc1918'], negDst: true, app: ['web-access'], desc: 'Everything that is not private goes to EDGE' }),
        secRule('Infra-DNS-Out', { from: ['Servers-Infra'], src: ['dc01'], to: ['Interco_Vsys'], dst: ['grp-rfc1918'], negDst: true, app: ['dns'] }),
        secRule('CI-to-Internet', { from: ['Servers-Infra'], src: ['ci01'], to: ['Interco_Vsys'], dst: ['grp-rfc1918'], negDst: true, app: ['web-access'], desc: 'Build server downloads' }),
        secRule('Backup-In', { from: ['Interco_Vsys'], src: ['bkp01'], to: ['Servers-Infra'], dst: ['file01'], app: ['ssh'] }),
      ],
      vsys2: [
        secRule('Corp-Web-Out', { from: ['Interco_Vsys'], src: ['net-office', 'net-guest'], to: ['Untrust'], app: ['web-access'] }),
        secRule('Infra-DNS-Out', { from: ['Interco_Vsys'], src: ['dc01'], to: ['Untrust'], app: ['dns'] }),
        secRule('CI-Out', { from: ['Interco_Vsys'], src: ['ci01'], to: ['Untrust'], app: ['web-access'] }),
        secRule('Mail-Out', { from: ['DMZ'], src: ['mail01'], to: ['Untrust'], app: ['smtp', 'dns'] }),
      ],
      vsys3: [
        secRule('App-to-DB', { from: ['App-Prod'], src: ['app01'], to: ['Database'], dst: ['db01'], app: ['postgres'], tags: ['prod'] }),
        secRule('UAT-from-Dev', { from: ['Interco_Vsys'], src: ['pc-dev01'], to: ['UAT'], dst: ['uat01'], app: ['ssh'] }),
        secRule('Backup-Out', { from: ['Backup'], src: ['bkp01'], to: ['Interco_Vsys'], dst: ['file01'], app: ['ssh'] }),
      ],
    },
    nat: {
      vsys1: [],
      vsys2: [
        natRule('Corp-Out', { from: ['Interco_Vsys'], to: 'Untrust', src: ['net-office', 'net-guest'], sType: 'dipp', sIf: 'ethernet1/1', desc: 'Users share the firewall public address' }),
        natRule('CI-Out', { from: ['Interco_Vsys'], to: 'Untrust', src: ['ci01'], sType: 'dipp', sIf: 'ethernet1/1' }),
        natRule('Mail-Out', { from: ['DMZ'], to: 'Untrust', src: ['mail01'], sType: 'dipp', sIf: 'ethernet1/1' }),
      ],
      vsys3: [],
    },
    pbf: { vsys1: [], vsys2: [], vsys3: [] },
    decryption: { vsys1: [], vsys2: [], vsys3: [] },
  };
}

const svc = (...l) => l.map((s) => {
  const [app, p] = s.split('@');
  const [proto, port] = p.split('/');
  return { app, proto, port: Number(port) };
});
const host = (name, ip, segment, o = {}) => {
  const base = ip.split('.').slice(0, 3).join('.');
  return { id: name, name, ip, prefix: 24, gw: `${base}.1`, segment, kind: 'server', user: '', services: [], ...o };
};
const net = (name, ip, o = {}) => ({ id: name, name, ip, prefix: 32, gw: '', segment: 'internet', internet: true, kind: 'internet', user: '', services: [], ...o });

export function baseLab() {
  return {
    isp: { ip: '203.0.113.1', net: '203.0.113.0/28', segment: 'port:ethernet1/1' },
    vlans: [
      { tag: 10, name: 'management' }, { tag: 20, name: 'office' }, { tag: 30, name: 'printers' }, { tag: 40, name: 'guest' }, { tag: 50, name: 'infra' }, { tag: 60, name: 'dmz' },
      { tag: 70, name: 'rnd' }, { tag: 110, name: 'app_prod' }, { tag: 120, name: 'database' }, { tag: 130, name: 'backup' }, { tag: 140, name: 'uat' }, { tag: 900, name: 'interco_vsys' },
    ],
    hosts: [
      host('adm-jump01', '10.10.10.10', 'vlan:10', { kind: 'pc', user: 'northpier\\nadia', services: svc('ssh@tcp/22') }),
      host('mon01', '10.10.10.20', 'vlan:10', { services: svc('ssh@tcp/22', 'ssl@tcp/443', 'syslog@udp/514') }),
      host('pc-finance01', '10.10.20.51', 'vlan:20', { kind: 'pc', user: 'northpier\\marie' }),
      host('pc-dev01', '10.10.20.62', 'vlan:20', { kind: 'pc', user: 'northpier\\tom' }),
      host('prn-floor1', '10.10.30.11', 'vlan:30', { kind: 'printer', services: svc('hp-jetdirect@tcp/9100', 'ipp@tcp/631', 'snmp@udp/161', 'web-browsing@tcp/80') }),
      host('guest-phone', '172.16.40.23', 'vlan:40', { kind: 'phone' }),
      host('dc01', '10.10.50.10', 'vlan:50', { services: svc('dns@udp/53', 'dns@tcp/53', 'kerberos@tcp/88', 'ldap@tcp/389', 'ms-ds-smb@tcp/445', 'ms-rdp@tcp/3389') }),
      host('file01', '10.10.50.20', 'vlan:50', { services: svc('ms-ds-smb@tcp/445', 'ssh@tcp/22') }),
      host('wiki01', '10.10.50.30', 'vlan:50', { gw: '10.10.50.254', services: svc('ssh@tcp/22', 'ssl@tcp/443') }),
      host('ci01', '10.10.50.40', 'vlan:50', { services: svc('ssh@tcp/22', 'ssl@tcp/443') }),
      host('web01', '10.20.60.10', 'vlan:60', { fqdn: 'www.northpier.example', publicIp: '203.0.113.10', category: 'business-and-economy', services: svc('ssl@tcp/443', 'web-browsing@tcp/80', 'ssh@tcp/22') }),
      host('mail01', '10.20.60.25', 'vlan:60', { services: svc('smtp@tcp/25', 'ssh@tcp/22') }),
      host('vpn-paul', '10.20.80.15', 'port:tunnel.1', { kind: 'pc', user: 'northpier\\paul' }),
      host('vpn-contractor', '10.20.80.44', 'port:tunnel.1', { kind: 'pc', user: 'northpier\\ext-kovacs' }),
      host('app01', '10.30.110.10', 'vlan:110', { services: svc('northpier-wms@tcp/8443', 'ssh@tcp/22') }),
      host('db01', '10.30.120.10', 'vlan:120', { services: svc('postgres@tcp/5432', 'ssh@tcp/22') }),
      host('bkp01', '10.30.130.10', 'vlan:130', { services: svc('ssh@tcp/22') }),
      host('uat01', '10.30.140.10', 'vlan:140', { services: svc('ssh@tcp/22', 'ssl@tcp/443') }),
      host('pc-lab01', '10.10.70.25', 'vlan:70', { kind: 'pc', user: 'northpier\\ines' }),
      net('visitor', '198.51.100.77', { desc: 'Someone at home' }),
      net('saas.example.com', '198.51.100.20', { fqdn: 'saas.example.com', category: 'business-and-economy', services: svc('ssl@tcp/443', 'web-browsing@tcp/80') }),
      net('github.com', '198.51.100.21', { fqdn: 'github.com', category: 'computer-and-internet-info', services: svc('ssl@tcp/443', 'web-browsing@tcp/80', 'ssh@tcp/22') }),
      net('api.github.com', '198.51.100.22', { fqdn: 'api.github.com', category: 'computer-and-internet-info', services: svc('ssl@tcp/443') }),
      net('portal.azure.com', '198.51.100.23', { fqdn: 'portal.azure.com', category: 'computer-and-internet-info', services: svc('ssl@tcp/443', 'web-browsing@tcp/80') }),
      net('bank.example.com', '198.51.100.30', { fqdn: 'bank.example.com', category: 'financial-services', services: svc('ssl@tcp/443') }),
      net('casino.example.com', '198.51.100.40', { fqdn: 'casino.example.com', category: 'gambling', services: svc('ssl@tcp/443', 'web-browsing@tcp/80') }),
      net('dns.example.net', '198.51.100.53', { fqdn: 'dns.example.net', category: 'computer-and-internet-info', services: svc('dns@udp/53', 'dns@tcp/53') }),
      net('files.example.org', '198.51.100.80', { fqdn: 'files.example.org', category: 'computer-and-internet-info', services: svc('ssl@tcp/443', 'web-browsing@tcp/80') }),
      net('sftp.partner.example', '192.0.2.22', { fqdn: 'sftp.partner.example', category: 'business-and-economy', services: svc('ssh@tcp/22', 'ssh@tcp/2222') }),
      net('c2.bad.example', '192.0.2.66', { fqdn: 'c2.bad.example', category: 'unknown', services: svc('ssl@tcp/443', 'web-browsing@tcp/80') }),
    ],
  };
}

// A normal morning, used to fill the logs.
export const AMBIENT = [
  { from: 'pc-finance01', to: 'dc01', app: 'dns' }, { from: 'pc-finance01', to: 'dc01', app: 'kerberos', port: 88, proto: 'tcp' }, { from: 'pc-finance01', to: 'file01', app: 'ms-ds-smb' },
  { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }, { from: 'pc-dev01', to: 'saas.example.com', app: 'ssl' }, { from: 'pc-dev01', to: 'uat01', app: 'ssh' },
  { from: 'pc-finance01', to: 'prn-floor1', app: 'hp-jetdirect' }, { from: 'guest-phone', to: 'saas.example.com', app: 'ssl' }, { from: 'guest-phone', to: 'file01', app: 'ms-ds-smb' },
  { from: 'mon01', to: 'dc01', app: 'ping' }, { from: 'mon01', to: 'prn-floor1', app: 'snmp' }, { from: 'adm-jump01', to: 'file01', app: 'ssh' }, { from: 'adm-jump01', to: 'wiki01', app: 'ssh' },
  { from: 'dc01', to: 'dns.example.net', app: 'dns' }, { from: 'ci01', to: 'github.com', app: 'ssl' }, { from: 'app01', to: 'db01', app: 'postgres' }, { from: 'app01', to: 'bkp01', app: 'ssh' }, { from: 'bkp01', to: 'file01', app: 'ssh' },
  { from: 'vpn-paul', to: 'file01', app: 'ms-ds-smb' }, { from: 'mail01', to: 'dns.example.net', app: 'dns' }, { from: 'pc-finance01', to: '192.0.2.66', app: 'ssl' },
  { from: 'visitor', to: '203.0.113.2', app: 'ssh' }, { from: 'pc-finance01', to: 'casino.example.com', app: 'ssl' },
];
