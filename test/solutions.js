// One valid answer per ticket, used by the tests. Players may solve them any other way.
import { secRule, natRule, decRule } from '../src/data/company.js';

const move = (list, name, before) => {
  const [r] = list.splice(list.findIndex((x) => x.name === name), 1);
  list.splice(list.findIndex((x) => x.name === before), 0, r);
};
const by = (l, name) => l.find((x) => x.name === name);
const net = (name, value) => ({ name, loc: 'shared', type: 'ip-netmask', value, tags: [], desc: '' });
let i = 0;
const S = (...a) => ({ ...secRule(...a), id: `s${++i}` });
const N = (...a) => ({ ...natRule(...a), id: `n${++i}` });
const D = (...a) => ({ ...decRule(...a), id: `d${++i}` });

export const SOLUTIONS = {
  'INC-3001': (c) => c.security.vsys1.push(S('Office-Print', { from: ['Office-Trust'], src: ['net-office'], to: ['Printers'], dst: ['prn-floor1'], app: ['hp-jetdirect'] })),
  'INC-3002': (c) => Object.assign(by(c.security.vsys1, 'TEMP-guest-fix'), { to: ['Interco_Vsys'], dst: ['grp-rfc1918'], negDst: true, app: ['web-access'], service: ['application-default'] }),
  'INC-3003': (c) => {
    c.mgmtProfiles.push({ name: 'ping-only', ping: true, permitted: [] });
    by(c.interfaces, 'ethernet1/2.10').mgmt = 'ping-only';
  },
  'INC-3004': (c) => move(c.security.vsys1, 'Dev-to-UAT', 'Block-Office-to-DC'),
  'INC-3005': (c) => {
    c.nat.vsys2.push(N('Web-In', { from: ['Untrust'], to: 'Untrust', dst: ['web01-public'], dType: 'static', dAddr: 'web01' }));
    c.security.vsys2.push(S('Web-In', { from: ['Untrust'], to: ['DMZ'], dst: ['web01-public'], app: ['ssl'] }));
  },
  'INC-3006': (c) => by(c.nat.vsys2, 'Corp-Out').src.push('dc01'),
  'INC-3007': (c) => {
    c.security.vsys1.push(S('Jump-to-App', { from: ['Management'], src: ['adm-jump01'], to: ['Interco_Vsys'], dst: ['app01'], app: ['ssh'] }));
    c.security.vsys3.push(S('Jump-to-App', { from: ['Interco_Vsys'], src: ['adm-jump01'], to: ['App-Prod'], dst: ['app01'], app: ['ssh'] }));
  },
  'INC-3008': (c) => {
    c.security.vsys2.push(S('VPN-Finance', { from: ['VPN-Users'], src: ['net-vpn'], user: ['grp-finance'], to: ['Interco_Vsys'], dst: ['file01'], app: ['ms-ds-smb'] }));
    c.security.vsys1.push(S('VPN-to-Files', { from: ['Interco_Vsys'], src: ['net-vpn'], to: ['Servers-Infra'], dst: ['file01'], app: ['ms-ds-smb'] }));
  },
  'INC-3009': (c) => {
    c.services.push({ name: 'tcp-2222', loc: 'shared', proto: 'tcp', port: '2222', desc: '' });
    c.security.vsys3.push(S('Partner-SFTP', { from: ['Backup'], src: ['bkp01'], to: ['Interco_Vsys'], dst: ['192.0.2.22'], app: ['ssh'], service: ['tcp-2222'] }));
    c.security.vsys2.push(S('Partner-SFTP', { from: ['Interco_Vsys'], src: ['bkp01'], to: ['Untrust'], dst: ['192.0.2.22'], app: ['ssh'], service: ['tcp-2222'] }));
    c.nat.vsys2.push(N('Backup-Out', { from: ['Interco_Vsys'], to: 'Untrust', src: ['bkp01'], sType: 'dipp', sIf: 'ethernet1/1' }));
  },
  'INC-3010': (c) => (by(c.security.vsys1, 'Office-to-Internet').profile = { mode: 'group', group: 'internet-strict' }),
  'INC-3011': (c) => (c.defaultRules.vsys3.inter.logEnd = true),
  'INC-3012': (c) => c.security.vsys1.unshift(S('Block-Threat-Feed', { to: ['Interco_Vsys'], dst: ['edl-known-bad'], service: ['any'], action: 'deny' })),
  'INC-3018': (c) => {
    c.urlCats.push({ name: 'build-sites', loc: 'shared', entries: ['github.com', '*.github.com', 'portal.azure.com'], desc: '' });
    by(c.security.vsys1, 'CI-to-Internet').url = ['build-sites'];
  },
  'INC-3013': (c, lab) => (by(lab.hosts, 'wiki01').gw = '10.10.50.1'),
  'INC-3014': (c) => by(c.vrs, 'vr-corp').routes.push({ name: 'dc-backup', dest: '10.30.130.0/24', nhType: 'ip', nextHop: '10.255.0.3', iface: '', metric: 10 }),
  'INC-3015': (c) => {
    c.zones.push({ vsys: 'vsys1', name: 'RnD', color: 'pink', userId: false, type: 'layer3' });
    c.interfaces.push({ name: 'ethernet1/2.70', kind: 'layer3', tag: '70', ip: '10.10.70.1/24', vsys: 'vsys1', zone: 'RnD', vr: 'vr-corp', mgmt: '', up: true });
    c.addresses.push(net('net-rnd', '10.10.70.0/24'));
    c.security.vsys1.push(S('RnD-to-Internet', { from: ['RnD'], src: ['net-rnd'], to: ['Interco_Vsys'], dst: ['grp-rfc1918'], negDst: true, app: ['web-access'] }));
    by(c.security.vsys2, 'Corp-Web-Out').src.push('net-rnd');
    by(c.nat.vsys2, 'Corp-Out').src.push('net-rnd');
  },
  'INC-3016': (c) => {
    c.nat.vsys2.unshift(N('Web-UTurn', { from: ['Interco_Vsys'], to: 'Untrust', dst: ['web01-public'], dType: 'static', dAddr: 'web01' }));
    c.security.vsys2.push(S('Office-to-Web', { from: ['Interco_Vsys'], src: ['net-office'], to: ['DMZ'], dst: ['web01-public'], app: ['ssl'] }));
  },
  'INC-3017': (c) => {
    by(c.security.vsys1, 'Office-to-Internet').profile = { mode: 'group', group: 'internet-strict' };
    c.decryption.vsys1.push(D('No-Decrypt-Banks', { from: ['Office-Trust'], url: ['financial-services'], action: 'no-decrypt' }));
    c.decryption.vsys1.push(D('Decrypt-Web', { from: ['Office-Trust'], to: ['Interco_Vsys'] }));
  },
};
