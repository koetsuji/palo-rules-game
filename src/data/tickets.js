import { tr } from '../i18n.js';
// Tickets are judged by sending traffic through the running config, never by comparing
// your rule to a stored answer. Any configuration that behaves correctly is accepted.
const pass = (label, flow) => ({ label, flow, want: 'pass' });
const block = (label, flow) => ({ label, flow, want: 'block' });
const test = (label, flow, fn) => ({ label, flow, want: 'test', fn });

export const LEVELS = [tr`Warm up`, tr`Day to day`, tr`On call`];

export const TICKETS = [
  {
    id: 'INC-3001', level: 0, title: tr`Marie cannot print`, from: tr`Marie, Finance`, where: 'vsys1',
    body: tr`New printer on the first floor, prn-floor1. My PC says "printer not responding". The rest of the office needs it too.`,
    checks: [
      pass(tr`pc-finance01 prints on prn-floor1 (tcp/9100)`, { from: 'pc-finance01', to: 'prn-floor1', app: 'hp-jetdirect' }),
      pass(tr`pc-dev01 prints on prn-floor1`, { from: 'pc-dev01', to: 'prn-floor1', app: 'hp-jetdirect' }),
      block(tr`The printer cannot open sessions to the office`, { from: 'prn-floor1', to: 'pc-finance01', app: 'ms-ds-smb' }),
      block(tr`The office does not reach the printer web page`, { from: 'pc-finance01', to: 'prn-floor1', app: 'web-browsing' }),
    ],
    hints: [
      tr`Test traffic, sit at pc-finance01 and type lpr -H prn-floor1 report.pdf. Then read which rule stopped it.`,
      tr`You need one security rule in vsys1, from Office-Trust to Printers.`,
      tr`Application hp-jetdirect, service application-default. Then commit.`,
    ],
    lesson: tr`Traffic between two zones is denied until a rule allows it. Only the direction that opens the session needs a rule.`,
  },
  {
    id: 'INC-3002', level: 0, title: tr`Clean up the guest Wi-Fi rule`, from: tr`Internal audit`, where: 'vsys1',
    body: tr`A guest phone can open our file server. We found a rule called TEMP-guest-fix that allows everything. Guests must keep web access and nothing else.`,
    checks: [
      pass(tr`Guests still browse the web`, { from: 'guest-phone', to: 'saas.example.com', app: 'ssl' }),
      block(tr`Guests cannot reach file01`, { from: 'guest-phone', to: 'file01', app: 'ms-ds-smb' }),
      block(tr`Guests cannot reach the printers`, { from: 'guest-phone', to: 'prn-floor1', app: 'hp-jetdirect' }),
      block(tr`Guests cannot SSH to the Internet`, { from: 'guest-phone', to: 'sftp.partner.example', app: 'ssh' }),
    ],
    hints: [
      tr`Internet is behind vsys2. Seen from vsys1, which zone does guest web traffic go to?`,
      tr`Tighten TEMP-guest-fix or replace it: Guest-WiFi to Interco_Vsys, application group web-access.`,
      tr`Interco_Vsys also leads to the datacenter. Look at how Office-to-Internet uses grp-rfc1918 with negate.`,
    ],
    lesson: tr`Temporary rules live forever unless someone reads them. Destination "any" includes your own servers.`,
  },
  {
    id: 'INC-3003', level: 0, title: tr`Monitoring cannot ping its gateway`, from: tr`Monitoring team`, where: 'vsys1',
    body: tr`mon01 has to ping the firewall address in the management VLAN, 10.10.10.1. It never answers. Ping only please, no admin access from there.`,
    checks: [
      pass(tr`mon01 pings 10.10.10.1`, { from: 'mon01', to: '10.10.10.1', app: 'ping' }),
      block(tr`mon01 cannot open the firewall web interface`, { from: 'mon01', to: '10.10.10.1', app: 'ssl' }),
      block(tr`The office cannot SSH to its gateway`, { from: 'pc-finance01', to: '10.10.20.1', app: 'ssh' }),
    ],
    hints: [
      tr`This is not a security rule problem: source and destination are in the same zone.`,
      tr`A data interface only answers if it has an interface management profile (Network, Interface Mgmt).`,
      tr`Create a profile that allows only ping and attach it to ethernet1/2.10. mgmt-full allows too much.`,
    ],
    lesson: tr`Traffic to the firewall itself passes the policy first, then the management profile of the interface.`,
  },
  {
    id: 'INC-3004', level: 0, title: tr`The rule exists but does nothing`, from: tr`Tom, Development`, where: 'vsys1',
    body: tr`I was told my SSH access to uat01 was open since last week. Still blocked. The rule is called Dev-to-UAT, I can see it on your screen.`,
    checks: [
      pass(tr`pc-dev01 opens SSH on uat01`, { from: 'pc-dev01', to: 'uat01', app: 'ssh' }),
      block(tr`Finance still cannot reach uat01`, { from: 'pc-finance01', to: 'uat01', app: 'ssh' }),
      block(tr`pc-dev01 still cannot reach db01`, { from: 'pc-dev01', to: 'db01', app: 'ssh' }),
    ],
    hints: [
      tr`Open Commit without changing anything and read the warnings.`,
      tr`Rules are read from the top. Which rule catches this traffic before Dev-to-UAT?`,
      tr`Move Dev-to-UAT above Block-Office-to-DC.`,
    ],
    lesson: tr`First match wins. A broad deny above a precise allow shadows it.`,
  },
  {
    id: 'INC-3005', level: 1, title: tr`Put the website online`, from: 'Marketing', where: 'vsys2',
    body: tr`www.northpier.example points to 203.0.113.10. The server web01 (10.20.60.10) is ready in the DMZ. It should answer in HTTPS from the Internet.`,
    checks: [
      pass(tr`A visitor opens https://203.0.113.10`, { from: 'visitor', to: '203.0.113.10', app: 'ssl' }),
      block(tr`A visitor cannot SSH to the server`, { from: 'visitor', to: '203.0.113.10', app: 'ssh' }),
    ],
    hints: [
      tr`Two things are missing in vsys2: a NAT rule and a security rule.`,
      tr`NAT looks at the packet before translation. 203.0.113.10 is on the Untrust side, so the NAT rule goes from Untrust to Untrust.`,
      tr`Security rule: from Untrust to DMZ (zone after NAT), destination web01-public (address before NAT), application ssl.`,
    ],
    lesson: tr`Destination NAT in one line: address before NAT, zone after NAT.`,
  },
  {
    id: 'INC-3006', level: 1, title: tr`DNS is allowed and still fails`, from: tr`Nadia, IT`, where: 'vsys2',
    body: tr`dc01 cannot resolve names through dns.example.net. I checked both vsys: Infra-DNS-Out says allow everywhere. The log says aged-out.`,
    checks: [
      pass(tr`dc01 resolves through dns.example.net`, { from: 'dc01', to: 'dns.example.net', app: 'dns' }),
      block(tr`dc01 still cannot browse the web`, { from: 'dc01', to: 'saas.example.com', app: 'ssl' }),
    ],
    hints: [
      tr`Allowed and aged-out means the packet left and no answer came back. Open the log entry and look at the NAT columns.`,
      tr`The packet reaches the Internet with source 10.10.50.10. Nobody can answer that.`,
      tr`Extend the source of the NAT rule Corp-Out in vsys2, or add a new one for dc01.`,
    ],
    lesson: tr`Allow is not enough for the Internet: a private source also needs source NAT.`,
  },
  {
    id: 'INC-3007', level: 1, title: tr`SSH to app01 in the datacenter`, from: tr`Nadia, IT`, where: tr`vsys1 and vsys3`,
    body: tr`I need SSH from the jump host adm-jump01 to app01. Only from the jump host, only to app01.`,
    checks: [
      pass(tr`adm-jump01 opens SSH on app01`, { from: 'adm-jump01', to: 'app01', app: 'ssh' }),
      block(tr`mon01 cannot`, { from: 'mon01', to: 'app01', app: 'ssh' }),
      block(tr`adm-jump01 does not reach db01`, { from: 'adm-jump01', to: 'db01', app: 'ssh' }),
    ],
    hints: [
      tr`The packet crosses two vsys over VLAN 900. Each vsys has its own rulebase.`,
      tr`vsys1: Management to Interco_Vsys. vsys3: Interco_Vsys to App-Prod.`,
    ],
    lesson: tr`With several vsys, one flow needs one rule per vsys it crosses.`,
  },
  {
    id: 'INC-3008', level: 1, title: tr`Finance works from home`, from: tr`Paul, Finance`, where: tr`vsys2 and vsys1`,
    body: tr`I am connected to the VPN but the file share on file01 does not open. Note from security: contractors use the same VPN and must not get in.`,
    checks: [
      pass(tr`vpn-paul opens the share on file01`, { from: 'vpn-paul', to: 'file01', app: 'ms-ds-smb' }),
      block(tr`vpn-contractor does not`, { from: 'vpn-contractor', to: 'file01', app: 'ms-ds-smb' }),
      block(tr`vpn-paul does not reach the datacenter`, { from: 'vpn-paul', to: 'db01', app: 'postgres' }),
    ],
    hints: [
      tr`Paul and the contractor share a zone and a subnet. The difference is the user.`,
      tr`vsys2: VPN-Users to Interco_Vsys, source user grp-finance, application ms-ds-smb, destination file01.`,
      tr`vsys1: Interco_Vsys to Servers-Infra for the VPN network.`,
    ],
    lesson: tr`User-ID works where the user enters the network: in the zone that has it enabled.`,
  },
  {
    id: 'INC-3009', level: 1, title: tr`Partner SFTP on port 2222`, from: tr`Operations`, where: tr`vsys3 and vsys2`,
    body: tr`bkp01 must send files to sftp.partner.example. They run SFTP on tcp/2222, not on 22. Nothing else should leave from that server.`,
    checks: [
      pass(tr`bkp01 reaches the partner on tcp/2222`, { from: 'bkp01', to: 'sftp.partner.example', app: 'ssh', port: 2222 }),
      block(tr`bkp01 cannot use port 22`, { from: 'bkp01', to: 'sftp.partner.example', app: 'ssh', port: 22 }),
      block(tr`bkp01 cannot browse`, { from: 'bkp01', to: 'saas.example.com', app: 'ssl' }),
    ],
    hints: [
      tr`SFTP is recognised as application ssh. application-default only accepts it on 22.`,
      tr`Create a service object tcp/2222 and use it in the rules of vsys3 and vsys2.`,
      tr`It leaves to the Internet, so remember source NAT in vsys2.`,
    ],
    lesson: tr`application-default pins an application to its usual port. Exceptions need a service object, kept as narrow as possible.`,
  },
  {
    id: 'INC-3010', level: 1, title: tr`A blocked virus that was not blocked`, from: tr`Security team`, where: tr`vsys1 or vsys2`,
    body: tr`We downloaded the EICAR test file over plain HTTP from pc-finance01. It went straight through. Normal browsing must keep working.`,
    checks: [
      test(tr`The EICAR file is stopped (HTTP)`, { from: 'pc-finance01', to: 'files.example.org', app: 'web-browsing', payload: 'eicar' }, (r) => r.status === 'threat'),
      pass(tr`Normal downloads still work`, { from: 'pc-finance01', to: 'files.example.org', app: 'web-browsing' }),
      pass(tr`The SaaS tools still work`, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }),
    ],
    hints: [
      tr`An allow rule does not look inside the traffic unless a security profile is attached.`,
      tr`Open Office-to-Internet, tab Actions, and attach a profile group.`,
      tr`av-default only alerts on HTTP. internet-strict resets the connection.`,
    ],
    lesson: tr`Policy decides who may talk. Profiles decide what may be inside.`,
  },
  {
    id: 'INC-3011', level: 1, title: tr`Nothing in the datacenter logs`, from: tr`Security team`, where: 'vsys3',
    body: tr`app01 is refused when it connects to bkp01, which is correct. But we see no trace of it in Monitor. We need those drops in the log.`,
    checks: [
      test(tr`The drop shows up in the vsys3 traffic log`, { from: 'app01', to: 'bkp01', app: 'ssh' }, (r) => !r.ok && r.logs.some((l) => l.vsys === 'vsys3')),
    ],
    hints: [
      tr`Which rule drops it? Look at the very bottom of the vsys3 security policy.`,
      tr`interzone-default does not log out of the box. It can be overridden.`,
    ],
    lesson: tr`The default deny is silent. On a real box, turning its log on is one of the first things to do.`,
  },
  {
    id: 'INC-3012', level: 1, title: tr`Infected machine calling home`, from: tr`Security team`, where: tr`vsys1 or vsys2`,
    body: tr`pc-finance01 talks to 192.0.2.66 over HTTPS. That address is on our threat feed. Block the whole feed, not just this address.`,
    checks: [
      block(tr`192.0.2.66 is blocked`, { from: 'pc-finance01', to: '192.0.2.66', app: 'ssl' }),
      { label: tr`An active deny rule uses the feed edl-known-bad`, want: 'config', fn: (c) => ['vsys1', 'vsys2'].some((v) => c.security[v].some((r) => !r.disabled && r.action !== 'allow' && r.dst.includes('edl-known-bad'))) },
      pass(tr`The rest of the web still works`, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }),
    ],
    hints: [
      tr`An external dynamic list can be used as a destination address, like any object.`,
      tr`The deny has to sit above the rule that allows web access.`,
    ],
    lesson: tr`Lists that refresh by themselves beat address objects that someone has to maintain.`,
  },
  {
    id: 'INC-3018', level: 1, title: tr`Only GitHub and Azure`, from: tr`Security team`, where: tr`vsys1 or vsys2`,
    body: tr`The build server ci01 can open any website. It only needs github.com, api.github.com and portal.azure.com. Everything else has to be refused.`,
    checks: [
      pass(tr`ci01 opens https://github.com`, { from: 'ci01', to: 'github.com', app: 'ssl' }),
      pass(tr`ci01 opens https://api.github.com`, { from: 'ci01', to: 'api.github.com', app: 'ssl' }),
      pass(tr`ci01 opens https://portal.azure.com`, { from: 'ci01', to: 'portal.azure.com', app: 'ssl' }),
      block(tr`ci01 cannot open other sites`, { from: 'ci01', to: 'saas.example.com', app: 'ssl' }),
      block(tr`ci01 cannot download from files.example.org`, { from: 'ci01', to: 'files.example.org', app: 'web-browsing' }),
      pass(tr`People still browse freely`, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }),
    ],
    hints: [
      tr`Large sites change address all the time, so list names, not IPs. Objects, URL Categories.`,
      tr`Create a category with github.com, *.github.com and portal.azure.com. The star covers what is under a name, not the name itself.`,
      tr`Open CI-to-Internet, tab Service and URL, and set your category. One of the two vsys is enough.`,
    ],
    lesson: tr`An allow-list is one rule with a URL category. What is not on the list falls to the default deny. It works without decryption because the site name is visible when the TLS session starts.`,
  },
  {
    id: 'INC-3013', level: 2, title: tr`wiki01 is dead after the migration`, from: tr`Nadia, IT`, where: 'anywhere',
    body: tr`We rebuilt wiki01. SSH from adm-jump01 times out. The rule Admins-to-Infra matches, action allow, session ends with aged-out, 0 bytes received. What is wrong with the firewall?`,
    checks: [
      pass(tr`adm-jump01 opens SSH on wiki01`, { from: 'adm-jump01', to: 'wiki01', app: 'ssh' }),
    ],
    hints: [
      tr`Compare with file01 in the same VLAN: that one works with the same rule.`,
      tr`The packet arrives. The reply does not. What does a server need to answer another subnet?`,
      tr`Lab, Endpoints, sit at wiki01 and type ip route. Compare the gateway with the address of ethernet1/2.50.`,
    ],
    lesson: tr`Allow plus aged-out plus 0 bytes received: stop editing rules and look at the server.`,
  },
  {
    id: 'INC-3014', level: 2, title: tr`Backup of file01 fails every night`, from: tr`Operations`, where: 'vsys1',
    body: tr`bkp01 connects to file01 over SSH. Rules are open in vsys3 and in vsys1, we checked twice. It never completes.`,
    checks: [
      pass(tr`bkp01 opens SSH on file01`, { from: 'bkp01', to: 'file01', app: 'ssh' }),
    ],
    hints: [
      tr`Trace it. Where does the reply go?`,
      tr`Look at the static routes of vr-corp. Every datacenter network is there, except one.`,
      tr`Add 10.30.130.0/24 with next hop 10.255.0.3, or replace the four routes with 10.30.0.0/16.`,
    ],
    lesson: tr`Every vsys needs a route in both directions. A default route hides the missing one.`,
  },
  {
    id: 'INC-3015', level: 2, title: tr`New team, new VLAN`, from: tr`Management`, where: tr`vsys1 and vsys2`,
    body: tr`The R&D team starts Monday. Their first PC, pc-lab01, is plugged into VLAN 70 with 10.10.70.25 and gateway 10.10.70.1. They get web access and nothing internal.`,
    checks: [
      pass(tr`pc-lab01 browses the web`, { from: 'pc-lab01', to: 'saas.example.com', app: 'ssl' }),
      block(tr`pc-lab01 does not reach file01`, { from: 'pc-lab01', to: 'file01', app: 'ms-ds-smb' }),
      block(tr`pc-lab01 does not reach the office`, { from: 'pc-lab01', to: 'pc-finance01', app: 'ms-rdp' }),
    ],
    hints: [
      tr`Start with Network: a zone in vsys1, then a subinterface ethernet1/2.70 with tag 70, address 10.10.70.1/24, virtual router vr-corp.`,
      tr`Then an address object for the network, and a rule in vsys1 to Interco_Vsys.`,
      tr`In vsys2 add the network to Corp-Web-Out and to the NAT rule Corp-Out.`,
    ],
    lesson: tr`Order that never fails: zone, interface, route, address objects, policy, NAT, commit, test.`,
  },
  {
    id: 'INC-3016', level: 2, title: tr`Our own website, from the office`, from: 'Marketing', where: 'vsys2', after: 'INC-3005',
    body: tr`Customers see www.northpier.example, we do not. From the office, https://203.0.113.10 times out.`,
    checks: [
      pass(tr`pc-finance01 opens https://203.0.113.10`, { from: 'pc-finance01', to: '203.0.113.10', app: 'ssl' }),
      pass(tr`The rest of the web still works`, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }),
      block(tr`The office cannot SSH to web01`, { from: 'pc-finance01', to: '203.0.113.10', app: 'ssh' }),
    ],
    hints: [
      tr`The office reaches vsys2 through Interco_Vsys, so a NAT rule that starts from Untrust does not match.`,
      tr`Add a destination NAT from Interco_Vsys to Untrust for web01-public, plus a security rule from Interco_Vsys to DMZ.`,
      tr`NAT is first match too. Corp-Out catches this traffic if your new rule sits below it.`,
    ],
    lesson: tr`This is U-turn NAT. The precise NAT rule goes above the general one.`,
  },
  {
    id: 'INC-3017', level: 2, title: tr`Same virus, over HTTPS`, from: tr`Security team`, where: tr`vsys1 or vsys2`, after: 'INC-3010',
    body: tr`We repeated the EICAR test over HTTPS and it passed again. We need inspection of web traffic, but banking sites have to stay private.`,
    checks: [
      test(tr`The EICAR file is stopped (HTTPS)`, { from: 'pc-finance01', to: 'files.example.org', app: 'ssl', payload: 'eicar' }, (r) => r.status === 'threat'),
      test(tr`Online banking works and is not decrypted`, { from: 'pc-finance01', to: 'bank.example.com', app: 'ssl' }, (r) => r.ok && !r.sessions.some((s) => s.decrypted)),
      pass(tr`Normal browsing still works`, { from: 'pc-finance01', to: 'saas.example.com', app: 'ssl' }),
    ],
    hints: [
      tr`A profile cannot read encrypted content. Policies, Decryption.`,
      tr`You need the profile group from INC-3010 in the same vsys as the decryption rule.`,
      tr`Two decryption rules: first no-decrypt for URL category financial-services, then decrypt for the rest.`,
    ],
    lesson: tr`No decryption, no inspection. Exceptions come first because decryption rules are first match as well.`,
  },
];

export function runTicket(ticket, simulate, cfg, lab) {
  const results = ticket.checks.map((c) => {
    if (c.want === 'config') return { ...c, ok: !!c.fn(cfg), result: null };
    const result = simulate(cfg, lab, c.flow);
    const ok = c.want === 'pass' ? result.ok : c.want === 'block' ? !result.ok : !!c.fn(result);
    return { ...c, ok, result };
  });
  return { ok: results.every((r) => r.ok), results };
}
