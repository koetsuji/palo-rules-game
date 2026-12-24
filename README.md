# Palo Rules

A firewall you can break. Answer tickets, write the rules, commit, send traffic and see which rule decided. In English and in French.

**Play it: https://koetsuji.github.io/palo-rules-game/**

![The network admin level](docs/admin.png)

## Two levels

**Beginner.** Rules are sentences ("Allow the web from Office to Internet"). You guess what will happen, then a packet walks across the map and stops at every question the firewall asks. Eight short tickets: default deny, stateful answers, least privilege, rule order, source NAT, destination NAT, applications versus ports, and two firewalls in a row. Hints when you are stuck, the real rule under every sentence, free play on the map, and a recap with the proper names.

![The beginner level](docs/beginner.png)

**Network admin.** One firewall split into three virtual systems, CORP, EDGE and DATACENTER, linked by VLAN 900 `interco_vsys`. Laid out like the console you already know:

| Tab | What you can configure |
|---|---|
| Policies | Security, NAT, policy based forwarding, decryption, best practice check |
| Objects | Addresses, groups (static and by tag), applications, services, dynamic lists, URL categories, tags, schedules, security profiles |
| Network | Interfaces and VLANs, zones, virtual routers, interface management profiles |
| Monitor | Traffic log with filter syntax, threat log, configuration log |
| Device | Command line, virtual systems, user groups, snapshots, export and import |
| Lab | Your own hosts and VLANs, traffic tests, and endpoints: sit at a machine with a terminal (`ssh`, `ping`, `curl`, `nc`, `traceroute`, `tcpdump`...) or a browser |

Eighteen tickets, from "Marie cannot print" to U-turn NAT and decryption. A ticket is judged by sending traffic through your running config, so any correct solution is accepted. A best practice check then tells you what an auditor would still circle.

**On call.** When the tickets run out, start an incident: one random thing breaks (a route, a tag, an object, a NAT source, a service on a server...), someone complains, and you find it. Every incident is checked before you get it, so it can always be fixed.

**Incident of the day.** The same incident for everyone, on a factory copy, while your own firewall waits on the side. Fix it, share your time. For a class, any word works as a code: everyone who opens `#/admin/incident/monday-group` gets the same broken firewall.

**Command line.** Device, Command Line takes the commands you would type over SSH: `show session all filter ...`, `show arp all | match ...`, `show counter global filter delta yes severity drop`, `test security-policy-match ...`, `test routing fib-lookup ...`. `?` shows what can follow and Tab completes.

The [2025 version](https://koetsuji.github.io/palo-rules-game/legacy/) is still there.

## How real is it?

The simulator follows the documented order for a new session: ingress zone, route lookup, NAT match on the original packet, second lookup after destination NAT, security policy (addresses before NAT, zone after NAT), App-ID, content inspection, egress. Then it walks the reply back, because a missing return route or a wrong gateway is half of real life.

Simplified on purpose: names always resolve, SaaS sites are seen as `ssl`, there is no HA, dynamic routing, QoS or VPN negotiation. The company, its addresses and its people are invented. No traffic leaves your browser.

## Run it

```
npm install
npm run dev      # local server
npm test         # engine, tickets, lessons, terminal, command line, incidents, in both languages
npm run deploy   # test, build and publish to GitHub Pages
```

Preact, plain CSS and a small packet engine in `src/engine` with no dependency.

Texts are written in English inside ``tr`...` ``, and `src/i18n/fr.js` holds the French. A test fails when a text has no translation. Console words (zone, commit, column names) stay in English on purpose, because that is what the real one shows.

Not affiliated with Palo Alto Networks.
