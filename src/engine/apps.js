// A cut-down App-ID catalogue: names and default ports follow the public App-ID naming.
const a = (name, category, risk, ports, extra = {}) => ({ name, category, risk, ports, ...extra });

export const APPS = [
  a('web-browsing', 'general-internet', 4, ['tcp/80'], { secure: ['tcp/443'], label: 'Plain web pages (HTTP)' }),
  a('ssl', 'networking', 4, ['tcp/443'], { encrypted: true, label: 'Encrypted web (HTTPS)' }),
  a('quic', 'networking', 1, ['udp/443'], { encrypted: true }),
  a('dns', 'networking', 3, ['udp/53', 'tcp/53'], { label: 'Name lookups' }),
  a('ping', 'networking', 2, ['icmp/0'], { label: 'Reachability test' }),
  a('traceroute', 'networking', 2, ['icmp/0', 'udp/33434']),
  a('ntp', 'business-systems', 2, ['udp/123']),
  a('ssh', 'networking', 4, ['tcp/22'], { encrypted: true, label: 'Remote shell, also SFTP and SCP' }),
  a('telnet', 'networking', 2, ['tcp/23']),
  a('ms-rdp', 'networking', 4, ['tcp/3389'], { label: 'Windows remote desktop' }),
  a('ms-ds-smb', 'business-systems', 3, ['tcp/445', 'tcp/139'], { label: 'Windows file shares' }),
  a('ldap', 'business-systems', 2, ['tcp/389', 'udp/389']),
  a('kerberos', 'business-systems', 2, ['tcp/88', 'udp/88']),
  a('active-directory', 'business-systems', 2, ['tcp/445', 'tcp/389'], { needs: ['ms-ds-smb', 'ldap', 'kerberos'] }),
  a('snmp', 'business-systems', 2, ['udp/161']),
  a('syslog', 'business-systems', 2, ['udp/514', 'tcp/514']),
  a('hp-jetdirect', 'business-systems', 2, ['tcp/9100'], { label: 'Network printing' }),
  a('ipp', 'business-systems', 2, ['tcp/631'], { label: 'Internet printing protocol' }),
  a('ftp', 'general-internet', 5, ['tcp/21']),
  a('rsync', 'business-systems', 2, ['tcp/873']),
  a('smtp', 'collaboration', 5, ['tcp/25', 'tcp/587']),
  a('imap', 'collaboration', 4, ['tcp/143', 'tcp/993']),
  a('sip', 'collaboration', 4, ['udp/5060', 'tcp/5060']),
  a('ms-teams', 'collaboration', 3, ['tcp/443', 'udp/3478'], { needs: ['ssl', 'web-browsing'] }),
  a('ms-office365', 'business-systems', 3, ['tcp/443', 'tcp/80'], { needs: ['ssl', 'web-browsing'] }),
  a('ms-update', 'business-systems', 4, ['tcp/443', 'tcp/80'], { needs: ['ssl', 'web-browsing'] }),
  a('github-base', 'business-systems', 3, ['tcp/443', 'tcp/22'], { needs: ['ssl', 'web-browsing'] }),
  a('youtube-base', 'media', 4, ['tcp/443', 'udp/443'], { needs: ['ssl', 'web-browsing'] }),
  a('facebook-base', 'collaboration', 4, ['tcp/443'], { needs: ['ssl', 'web-browsing'] }),
  a('postgres', 'business-systems', 2, ['tcp/5432']),
  a('mysql', 'business-systems', 2, ['tcp/3306']),
  a('mssql-db', 'business-systems', 2, ['tcp/1433']),
  a('oracle', 'business-systems', 2, ['tcp/1521']),
  a('ike', 'networking', 2, ['udp/500']),
  a('ipsec-esp-udp', 'networking', 2, ['udp/4500'], { encrypted: true }),
  a('bittorrent', 'general-internet', 5, ['tcp/6881', 'udp/6881'], { label: 'Peer to peer file sharing' }),
  a('tor', 'networking', 5, ['tcp/443', 'tcp/9001'], { encrypted: true, needs: ['ssl'] }),
  a('unknown-tcp', 'unknown', 1, []),
  a('unknown-udp', 'unknown', 1, []),
];

export const APP_CATEGORIES = [...new Set(APPS.map((x) => x.category))];

export const URL_CATEGORIES = [
  'business-and-economy', 'computer-and-internet-info', 'news', 'financial-services', 'social-networking',
  'streaming-media', 'gambling', 'adult', 'malware', 'phishing', 'command-and-control', 'unknown',
];

export const PAYLOADS = [
  { id: 'none', label: 'Normal content' },
  { id: 'eicar', label: 'EICAR antivirus test file' },
  { id: 'exploit', label: 'Exploit attempt (critical)' },
  { id: 'c2', label: 'Command and control beacon' },
  { id: 'exe', label: 'Windows .exe download' },
];

export const PREDEFINED_SERVICES = [
  { name: 'service-http', loc: 'predefined', proto: 'tcp', port: '80,8080' },
  { name: 'service-https', loc: 'predefined', proto: 'tcp', port: '443' },
];
