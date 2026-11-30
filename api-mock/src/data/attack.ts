import type { AttackTactic, AttackTechnique } from '@honeypot/shared';

/** Enterprise ATT&CK tactics relevant to honeypot observation, in matrix order. */
export const ATTACK_TACTICS: AttackTactic[] = [
  { id: 'TA0043', name: 'Reconnaissance', url: 'https://attack.mitre.org/tactics/TA0043/' },
  { id: 'TA0001', name: 'Initial Access', url: 'https://attack.mitre.org/tactics/TA0001/' },
  { id: 'TA0002', name: 'Execution', url: 'https://attack.mitre.org/tactics/TA0002/' },
  { id: 'TA0003', name: 'Persistence', url: 'https://attack.mitre.org/tactics/TA0003/' },
  { id: 'TA0011', name: 'Command and Control', url: 'https://attack.mitre.org/tactics/TA0011/' },
  { id: 'TA0006', name: 'Credential Access', url: 'https://attack.mitre.org/tactics/TA0006/' },
  { id: 'TA0007', name: 'Discovery', url: 'https://attack.mitre.org/tactics/TA0007/' },
  { id: 'TA0008', name: 'Lateral Movement', url: 'https://attack.mitre.org/tactics/TA0008/' },
  { id: 'TA0010', name: 'Exfiltration', url: 'https://attack.mitre.org/tactics/TA0010/' },
  { id: 'TA0040', name: 'Impact', url: 'https://attack.mitre.org/tactics/TA0040/' },
];

/** Curated subset of Enterprise techniques observable in honeypot interactions. */
export const ATTACK_TECHNIQUES: AttackTechnique[] = [
  {
    id: 'T1595', name: 'Active Scanning', tacticIds: ['TA0043'], isSubTechnique: false,
    platforms: ['PRE'], parentId: undefined,
    description: 'Adversaries probe victim IP ranges and services to discover exploitable hosts before an attack.',
    detectionHint: 'High connection rates against sensor ports with minimal session interaction; repeated SYN patterns from a single source.',
  },
  {
    id: 'T1595.001', name: 'Scanning IP Blocks', tacticIds: ['TA0043'], isSubTechnique: true, parentId: 'T1595',
    platforms: ['PRE'],
    description: 'Adversaries scan sequential or targeted IP blocks to enumerate live hosts and open services.',
    detectionHint: 'Sequential or clustered source ports touching multiple sensors across segments in a short window.',
  },
  {
    id: 'T1595.002', name: 'Vulnerability Scanning', tacticIds: ['TA0043'], isSubTechnique: true, parentId: 'T1595',
    platforms: ['PRE'],
    description: 'Adversaries scan for vulnerable software versions or misconfigurations using known fingerprinting behavior.',
    detectionHint: 'Scanner user agents (zgrab, Nmap, Masscan) or repeated requests against known-vulnerable endpoint paths.',
  },
  {
    id: 'T1592', name: 'Gather Victim Host Information', tacticIds: ['TA0043'], isSubTechnique: false,
    platforms: ['PRE'],
    description: 'Adversaries collect information about victim hosts, including hardware, software and configuration details.',
    detectionHint: 'Banner grabs followed by no further interaction; requests for version-revealing endpoints such as /phpinfo.',
  },
  {
    id: 'T1589', name: 'Gather Victim Identity Information', tacticIds: ['TA0043'], isSubTechnique: false,
    platforms: ['PRE'],
    description: 'Adversaries collect usernames, email addresses and other identity data to support follow-on activity.',
    detectionHint: 'Authentication attempts enumerating multiple distinct usernames from one source.',
  },
  {
    id: 'T1190', name: 'Exploit Public-Facing Application', tacticIds: ['TA0001'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries attempt to exploit weaknesses in internet-facing services to gain initial access.',
    detectionHint: 'Injection patterns, path traversal, or malformed requests targeting application endpoints.',
  },
  {
    id: 'T1078', name: 'Valid Accounts', tacticIds: ['TA0001', 'TA0003', 'TA0006'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries obtain and abuse credentials of existing accounts to evade detection and persist.',
    detectionHint: 'Authentication succeeding after sequences of failures, followed by unusual post-auth behavior.',
  },
  {
    id: 'T1078.001', name: 'Default Accounts', tacticIds: ['TA0001', 'TA0003', 'TA0006'], isSubTechnique: true, parentId: 'T1078',
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries use vendor-default or well-known accounts (e.g. anonymous FTP) that are often left enabled.',
    detectionHint: 'ANONYMOUS or factory-default logins against FTP and database sensors.',
  },
  {
    id: 'T1133', name: 'External Remote Services', tacticIds: ['TA0001', 'TA0003'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries leverage externally reachable remote services such as SSH to gain and persist access.',
    detectionHint: 'Sustained authentication pressure against remote service sensors from distributed sources.',
  },
  {
    id: 'T1059', name: 'Command and Scripting Interpreter', tacticIds: ['TA0002'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'macOS'],
    description: 'Adversaries abuse shell interpreters and scripting runtimes to execute commands.',
    detectionHint: 'Post-authentication command sequences captured by sensors (evidence only — never executed).',
  },
  {
    id: 'T1059.004', name: 'Unix Shell', tacticIds: ['TA0002'], isSubTechnique: true, parentId: 'T1059',
    platforms: ['Linux', 'macOS'],
    description: 'Adversaries interact with Unix shells to run commands and chain tooling.',
    detectionHint: 'Shell metacharacters, pipes and redirection in captured command attempts.',
  },
  {
    id: 'T1059.003', name: 'Windows Command Shell', tacticIds: ['TA0002'], isSubTechnique: true, parentId: 'T1059',
    platforms: ['Windows'],
    description: 'Adversaries use cmd.exe and batch syntax to execute commands on Windows targets.',
    detectionHint: 'cmd.exe invocations or .bat/.ps1 references in captured activity.',
  },
  {
    id: 'T1098', name: 'Account Manipulation', tacticIds: ['TA0003'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries modify accounts to maintain access, such as adding SSH keys or creating privileged users.',
    detectionHint: 'Captured useradd/authorized_keys modifications or GRANT statements on database sensors.',
  },
  {
    id: 'T1136', name: 'Create Account', tacticIds: ['TA0003'], isSubTechnique: false,
    platforms: ['Windows', 'Linux'],
    description: 'Adversaries create new accounts to establish persistence on a compromised system.',
    detectionHint: 'Account creation commands or database CREATE USER statements in captured evidence.',
  },
  {
    id: 'T1505.003', name: 'Web Shell', tacticIds: ['TA0003'], isSubTechnique: true, parentId: 'T1505',
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries upload web shells to servers for persistent interactive access.',
    detectionHint: 'File upload attempts with script extensions (.php, .jsp, .asp) onto service sensors.',
  },
  {
    id: 'T1071', name: 'Application Layer Protocol', tacticIds: ['TA0011'], isSubTechnique: false,
    platforms: ['Linux', 'Windows', 'Network'],
    description: 'Adversaries use common application-layer protocols to blend command and control traffic with legitimate traffic.',
    detectionHint: 'Post-auth beaconing patterns or repeated fetches of the same URL from sensor evidence.',
  },
  {
    id: 'T1071.001', name: 'Web Protocols', tacticIds: ['TA0011'], isSubTechnique: true, parentId: 'T1071',
    platforms: ['Linux', 'Windows', 'Network'],
    description: 'Adversaries use HTTP/S for command and control, exfiltration or payload retrieval.',
    detectionHint: 'Outbound download attempts referencing external hosts in captured command evidence.',
  },
  {
    id: 'T1105', name: 'Ingress Tool Transfer', tacticIds: ['TA0011'], isSubTechnique: false,
    platforms: ['Linux', 'Windows', 'macOS'],
    description: 'Adversaries transfer tooling or payloads onto a compromised host from external systems.',
    detectionHint: 'wget/curl download attempts captured in command evidence; never executed by sensors.',
  },
  {
    id: 'T1571', name: 'Non-Standard Port', tacticIds: ['TA0011'], isSubTechnique: false,
    platforms: ['Linux', 'Windows', 'Network'],
    description: 'Adversaries communicate over non-standard ports to bypass filtering expectations.',
    detectionHint: 'Service protocols observed on unusual sensor ports (e.g. HTTP on 8080 probes, MySQL on non-3306).',
  },
  {
    id: 'T1110', name: 'Brute Force', tacticIds: ['TA0006'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries attempt to guess passwords or reuse credentials against authentication surfaces.',
    detectionHint: 'High-frequency authentication failures per source across one or more sensors.',
  },
  {
    id: 'T1110.001', name: 'Password Guessing', tacticIds: ['TA0006'], isSubTechnique: true, parentId: 'T1110',
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries iterate over a small set of likely passwords against one or few accounts.',
    detectionHint: 'Repeated failures for the same username with varying passwords.',
  },
  {
    id: 'T1110.003', name: 'Password Spraying', tacticIds: ['TA0006'], isSubTechnique: true, parentId: 'T1110',
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries try a small set of common passwords across many usernames to avoid lockouts.',
    detectionHint: 'Failures spread across many distinct usernames with a narrow password set.',
  },
  {
    id: 'T1110.004', name: 'Credential Stuffing', tacticIds: ['TA0006'], isSubTechnique: true, parentId: 'T1110',
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries replay credentials obtained from breaches against web login endpoints.',
    detectionHint: 'Web login form failures at high rate with rotating username/password pairs.',
  },
  {
    id: 'T1552', name: 'Unsecured Credentials', tacticIds: ['TA0006'], isSubTechnique: false,
    platforms: ['Linux', 'Windows', 'Network'],
    description: 'Adversaries search for credentials stored insecurely on systems or exposed by services.',
    detectionHint: 'Requests for .env, configuration dumps, key files or credential tables in evidence.',
  },
  {
    id: 'T1552.001', name: 'Credentials In Files', tacticIds: ['TA0006'], isSubTechnique: true, parentId: 'T1552',
    platforms: ['Linux', 'Windows'],
    description: 'Adversaries look for credentials in files such as private keys, shadow files or application secrets.',
    detectionHint: 'Captured reads of /etc/shadow, authorized_keys, .env or win.ini.',
  },
  {
    id: 'T1003', name: 'OS Credential Dumping', tacticIds: ['TA0006'], isSubTechnique: false,
    platforms: ['Windows', 'Linux'],
    description: 'Adversaries attempt to dump credential material from the operating system.',
    detectionHint: 'References to /etc/shadow, SAM, or dumping tools in captured commands.',
  },
  {
    id: 'T1046', name: 'Network Service Discovery', tacticIds: ['TA0007'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries enumerate services running on remote hosts to locate targets for lateral movement.',
    detectionHint: 'Captured nmap/netstat usage or sequential port probing in evidence.',
  },
  {
    id: 'T1082', name: 'System Information Discovery', tacticIds: ['TA0007'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'macOS'],
    description: 'Adversaries gather OS and hardware details to shape follow-on actions.',
    detectionHint: 'Captured uname, /proc reads or systeminfo-style commands.',
  },
  {
    id: 'T1087', name: 'Account Discovery', tacticIds: ['TA0007'], isSubTechnique: false,
    platforms: ['Windows', 'Linux'],
    description: 'Adversaries enumerate accounts to understand privilege landscape.',
    detectionHint: 'Reads of /etc/passwd, mysql.user or directory listings of home paths.',
  },
  {
    id: 'T1083', name: 'File and Directory Discovery', tacticIds: ['TA0007'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'macOS'],
    description: 'Adversaries enumerate files and directories to locate sensitive data.',
    detectionHint: 'Recursive find/ls patterns or FTP directory walks in evidence.',
  },
  {
    id: 'T1018', name: 'Remote System Discovery', tacticIds: ['TA0007'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries identify remote hosts and their roles within a network.',
    detectionHint: 'ARP/ping sweeps or netstat output captured in command evidence.',
  },
  {
    id: 'T1021', name: 'Remote Services', tacticIds: ['TA0008'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries use remote service protocols to move laterally between systems.',
    detectionHint: 'Authentication pressure against multiple service sensors from one source.',
  },
  {
    id: 'T1021.004', name: 'SSH', tacticIds: ['TA0008'], isSubTechnique: true, parentId: 'T1021',
    platforms: ['Linux', 'macOS', 'Network'],
    description: 'Adversaries abuse SSH to move laterally using valid credentials or keys.',
    detectionHint: 'SSH sessions following credential capture behavior in prior evidence.',
  },
  {
    id: 'T1021.001', name: 'Remote Desktop Protocol', tacticIds: ['TA0008'], isSubTechnique: true, parentId: 'T1021',
    platforms: ['Windows'],
    description: 'Adversaries use RDP to laterally move between Windows systems.',
    detectionHint: 'RDP-style handshake artifacts against decoy services.',
  },
  {
    id: 'T1041', name: 'Exfiltration Over C2 Channel', tacticIds: ['TA0010'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries exfiltrate data over an existing command and control channel.',
    detectionHint: 'Archival plus upload command patterns captured in evidence.',
  },
  {
    id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tacticIds: ['TA0010'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries exfiltrate data using protocols other than the primary C2 channel.',
    detectionHint: 'DNS/FTP/SMTP references in captured exfil-style command sequences.',
  },
  {
    id: 'T1486', name: 'Data Encrypted for Impact', tacticIds: ['TA0040'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'macOS'],
    description: 'Adversaries encrypt data on target systems to deny availability (ransomware behavior).',
    detectionHint: 'Ransom-note creation or mass file-extension rewrite attempts in evidence.',
  },
  {
    id: 'T1498', name: 'Network Denial of Service', tacticIds: ['TA0040'], isSubTechnique: false,
    platforms: ['Windows', 'Linux', 'Network'],
    description: 'Adversaries exhaust network bandwidth or service capacity to deny availability.',
    detectionHint: 'Extreme connection rates far above scanner baselines from distributed sources.',
  },
];

export const ATTACK_TECHNIQUE_BY_ID: Record<string, AttackTechnique> = Object.fromEntries(
  ATTACK_TECHNIQUES.map((t) => [t.id, t]),
);

export const ATTACK_TACTIC_BY_ID: Record<string, AttackTactic> = Object.fromEntries(
  ATTACK_TACTICS.map((t) => [t.id, t]),
);
