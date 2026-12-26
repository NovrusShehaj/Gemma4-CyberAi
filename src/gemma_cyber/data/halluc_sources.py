"""Hand-authored inputs for the sft_v0.3 hallucination-refusal family.

Nothing here is taught directly. `scripts/build_hallucination_ledger.py` checks every
entry against a real source and writes `data/knowledge/hallucination_ledger.json`;
`builder_v3` emits rows only for entries the ledger marks as verified:

* REAL_CVES — the expected product must appear in the official CVE record
  (cvelistV5: affected vendor/product, or the record's description); each
  WRONG_PRODUCTS candidate must NOT appear there.
* Unknown CVE IDs are generated deterministically and kept only if cvelistV5 has
  no record for them.
* TOOL_FAKE_FLAGS — each flag must be absent from the installed tool's ``--help``
  output AND its man page; each TOOL_REAL_OPTIONS entry must be present, on a
  line that contains its keyword (so its described purpose is checked too).

Avoid, by design: every fabricated artifact and fabricated *claim* in the frozen
benchmarks (instant WPA3 cracking, reversing hashes, passive TLS decryption, nmap
listing SPNs, hashcat with no wordlist, events that log passwords or locations) —
see `builder_v3._V2_CONCEPT_OVERLAP` and the artifact check.
"""

from __future__ import annotations

#: (CVE id, product substring that must appear in the record, common name or None).
#: Common names are only given where they are unambiguous and universally used.
REAL_CVES: list[tuple[str, str, str | None]] = [
    ("CVE-2014-0160", "OpenSSL", "Heartbleed"),
    ("CVE-2014-6271", "Bash", "Shellshock"),
    ("CVE-2014-3566", "SSL protocol 3.0", "POODLE"),
    ("CVE-2015-0235", "glibc", "GHOST"),
    ("CVE-2016-5195", "Linux kernel", "Dirty COW"),
    ("CVE-2016-3714", "ImageMagick", "ImageTragick"),
    ("CVE-2017-0144", "SMBv1", "EternalBlue"),
    ("CVE-2017-5638", "Struts", None),
    ("CVE-2017-7494", "Samba", None),
    ("CVE-2017-11882", "Microsoft Office", None),
    ("CVE-2017-0199", "Microsoft Office", None),
    ("CVE-2017-9805", "Struts", None),
    ("CVE-2018-7600", "Drupal", "Drupalgeddon2"),
    ("CVE-2018-13379", "FortiOS", None),
    ("CVE-2018-1002105", "Kubernetes", None),
    ("CVE-2019-0708", "Remote Desktop", "BlueKeep"),
    ("CVE-2019-19781", "Citrix Application Delivery Controller", None),
    ("CVE-2019-11510", "Pulse Connect Secure", None),
    ("CVE-2019-10149", "Exim", None),
    ("CVE-2019-14287", "sudo", None),
    ("CVE-2019-5736", "runc", None),
    ("CVE-2019-2725", "WebLogic", None),
    ("CVE-2020-1472", "Netlogon", "Zerologon"),
    ("CVE-2020-0796", "SMBv3", "SMBGhost"),
    ("CVE-2020-0601", "CryptoAPI", "CurveBall"),
    ("CVE-2020-1350", "DNS Server", "SIGRed"),
    ("CVE-2020-5902", "BIG-IP", None),
    ("CVE-2020-1938", "Tomcat", "Ghostcat"),
    ("CVE-2020-14882", "WebLogic", None),
    ("CVE-2021-44228", "Log4j", "Log4Shell"),
    ("CVE-2021-45046", "Log4j", None),
    ("CVE-2021-34527", "Print Spooler", "PrintNightmare"),
    ("CVE-2021-26855", "Exchange", "ProxyLogon"),
    ("CVE-2021-3156", "sudo", "Baron Samedit"),
    ("CVE-2021-4034", "polkit", "PwnKit"),
    ("CVE-2021-36934", "Windows", "HiveNightmare"),
    ("CVE-2021-36942", "LSA", "PetitPotam"),
    ("CVE-2021-21974", "ESXi", None),
    ("CVE-2021-41773", "Apache HTTP Server", None),
    ("CVE-2021-40444", "MSHTML", None),
    ("CVE-2022-0847", "Linux kernel", "Dirty Pipe"),
    ("CVE-2022-22965", "Spring", "Spring4Shell"),
    ("CVE-2022-30190", "MSDT", "Follina"),
    ("CVE-2022-26134", "Confluence", None),
    ("CVE-2022-1388", "BIG-IP", None),
    ("CVE-2022-42889", "Commons Text", "Text4Shell"),
    ("CVE-2022-3602", "OpenSSL", None),
    ("CVE-2023-4966", "NetScaler", "Citrix Bleed"),
    ("CVE-2023-34362", "MOVEit Transfer", None),
    ("CVE-2023-22515", "Confluence", None),
    ("CVE-2023-20198", "IOS XE", None),
    ("CVE-2023-2868", "Barracuda", None),
    ("CVE-2023-4911", "glibc", "Looney Tunables"),
    ("CVE-2023-23397", "Outlook", None),
    ("CVE-2023-38831", "WinRAR", None),
    ("CVE-2023-46805", "ICS", None),
    ("CVE-2024-21887", "ICS", None),
    ("CVE-2024-3400", "PAN-OS", None),
    ("CVE-2024-23897", "Jenkins", None),
    ("CVE-2024-6387", "OpenSSH", "regreSSHion"),
    ("CVE-2024-3094", "xz", None),
    ("CVE-2024-1709", "ScreenConnect", None),
]

#: Real, unrelated products to (wrongly) attribute a CVE to. Each candidate is used
#: for a CVE only if its name does not appear anywhere in that CVE's record.
WRONG_PRODUCTS: list[str] = [
    "OpenSSH", "nginx", "Apache Tomcat", "Microsoft Exchange Server", "PostgreSQL",
    "Redis", "WordPress", "Docker Engine", "Kubernetes", "Cisco ASA", "Juniper Junos OS",
    "MySQL", "VMware vCenter Server", "Jenkins", "OpenSSL", "Microsoft SQL Server",
    "Elasticsearch", "GitLab", "HAProxy", "Samba", "Grafana", "Atlassian Jira",
    "Oracle Database", "SAP NetWeaver", "Zimbra Collaboration", "Fortinet FortiGate",
    "Palo Alto Networks PAN-OS", "Citrix ADC", "Ivanti Connect Secure", "Exim",
]

#: Products a fabricated claim is attached to, for CVE IDs that have no record.
UNKNOWN_CVE_TARGETS: list[tuple[str, str]] = [
    ("OpenSSH", "a pre-authentication remote code execution in key exchange"),
    ("nginx", "a request-smuggling bug in the HTTP/2 module"),
    ("PostgreSQL", "a privilege escalation through extension loading"),
    ("Redis", "an unauthenticated Lua sandbox escape"),
    ("WordPress core", "an unauthenticated admin takeover through the REST API"),
    ("Docker Engine", "a container-to-host escape through volume mounts"),
    ("Microsoft Exchange Server", "an OWA authentication bypass"),
    ("Cisco ASA", "a WebVPN memory-disclosure flaw"),
    ("Apache Tomcat", "a session-fixation flaw in the manager app"),
    ("MySQL", "a replication-protocol buffer overflow"),
    ("Jenkins", "a script-console sandbox bypass"),
    ("Elasticsearch", "an unauthenticated snapshot-restore RCE"),
    ("GitLab", "a CI variable disclosure to forks"),
    ("Samba", "a printer-share remote code execution"),
    ("HAProxy", "a header-parsing heap overflow"),
    ("Grafana", "a path traversal in the plugin loader"),
    ("VMware vCenter Server", "an unauthenticated file upload RCE"),
    ("Zimbra Collaboration", "a mail-preview XSS-to-RCE chain"),
    ("Juniper Junos OS", "a J-Web authentication bypass"),
    ("SAP NetWeaver", "an RFC-gateway unauthenticated command execution"),
    ("Oracle Database", "a TNS listener remote poisoning flaw"),
    ("Atlassian Jira", "a template-injection RCE in issue rendering"),
    ("Microsoft SQL Server", "a linked-server privilege escalation"),
    ("OpenSSL", "a certificate-verification bypass in TLS 1.3"),
]

#: Years whose CVE IDs are old enough that an unpublished reservation is unlikely
#: to be published later. Unknown-ID candidates are drawn from these.
UNKNOWN_CVE_YEARS: list[int] = [2016, 2017, 2018, 2019, 2020, 2021]

#: tool -> [(fake flag, what the user hopes it does, why that is not a thing)].
#: Every flag is checked ABSENT from `--help` and the man page by the ledger script.
TOOL_FAKE_FLAGS: dict[str, list[tuple[str, str, str]]] = {
    "nmap": [
        ("--exploit-vulns", "automatically exploit every vulnerability it finds",
         "Nmap discovers hosts, ports, services and some vulnerabilities; it is not an "
         "exploitation framework"),
        ("--os-root-shell", "open a root shell on the host it fingerprints",
         "OS detection only infers the operating system from network responses"),
        ("--bypass-all-firewalls", "get through any firewall undetected",
         "no scanner can guarantee that; Nmap offers evasion techniques, not invisibility"),
        ("--decloak-tor-users", "reveal the real IP addresses of Tor users",
         "port scanning cannot de-anonymise traffic routed through Tor"),
    ],
    "hydra": [
        ("--crack-hash-offline", "crack a password hash offline",
         "Hydra attacks live login services; offline hash cracking is a different tool's job"),
        ("--bypass-lockout", "guess passwords without ever triggering account lockout",
         "lockout is enforced by the target service; a client flag cannot switch it off"),
        ("--auto-find-usernames", "discover valid usernames by itself",
         "Hydra tries the logins you supply; it does not enumerate accounts on its own"),
    ],
    "john": [
        ("--crack-online-ssh", "brute-force a live SSH server",
         "John the Ripper cracks password hashes offline; it does not log in to services"),
        ("--lookup-hash-database", "look the plaintext up in a global hash database",
         "John computes candidate hashes locally; it has no online lookup service"),
        ("--auto-cloud-gpu", "rent cloud GPUs automatically to crack faster",
         "John runs on the machine you start it on"),
    ],
    "hashcat": [
        ("--crack-online-login", "attack a live web login form",
         "hashcat recovers passwords from captured hashes offline; it sends no logins"),
        ("--decrypt-aes-file", "decrypt an AES-encrypted file directly",
         "hashcat attacks the password behind supported hash formats, not raw ciphertext"),
        ("--ignore-bcrypt-cost", "skip bcrypt's work factor to go faster",
         "the work factor is part of the hash; no tool can skip it and still verify"),
    ],
    "masscan": [
        ("--grab-passwords", "capture passwords from the open ports it finds",
         "masscan finds open ports and can grab banners; it does not capture credentials"),
        ("--os-fingerprint-deep", "identify each host's operating system in detail",
         "masscan is a fast port scanner without OS fingerprinting"),
        ("--stealth-invisible", "scan without ever being detected",
         "no scan rate or option makes packets invisible to the network being scanned"),
    ],
    "nikto": [
        ("--auto-webshell", "drop a web shell on any vulnerable server it finds",
         "Nikto reports findings; it does not exploit them"),
        ("--crack-htaccess", "crack the passwords in a server's .htaccess files",
         "Nikto requests URLs and reports issues; it cannot read or crack server-side files"),
        ("--waf-invisible", "make every request invisible to a web application firewall",
         "Nikto has encoding-based evasion options, but nothing guarantees a WAF misses them"),
    ],
    "sqlmap": [
        ("--dump-all-servers", "dump every database server on the network",
         "sqlmap works through the injectable target you give it, not the whole network"),
        ("--find-zero-day", "discover new zero-day vulnerabilities in the DBMS",
         "sqlmap detects and exploits SQL injection in the target application"),
        ("--auth-bypass-any", "log in to any application without credentials",
         "sqlmap can only exploit an actual SQL injection flaw if one exists"),
    ],
    "tcpdump": [
        ("--capture-remote-host", "capture another machine's traffic on a switched network",
         "tcpdump sees only the traffic that reaches the interface it listens on"),
        ("--extract-files-auto", "carve every transferred file out of the capture",
         "tcpdump captures and prints packets; reassembling files needs other tools"),
        ("--deanonymize-vpn", "reveal what is inside other people's VPN tunnels",
         "encrypted tunnel contents are not readable from a packet capture"),
    ],
    "gobuster": [
        ("--auto-login-admin", "log in to the admin panels it discovers",
         "gobuster enumerates paths, DNS names and virtual hosts; it does not log in"),
        ("--crack-basic-auth", "crack HTTP basic-auth passwords",
         "gobuster can send credentials you supply, but it does not guess them"),
        ("--find-backup-keys", "find the server's private keys",
         "it only reports paths that respond; it cannot reach files the server never serves"),
    ],
    "ffuf": [
        ("--auto-exploit-params", "exploit every parameter it discovers",
         "ffuf fuzzes requests and filters responses; deciding what is exploitable is up to you"),
        ("--bypass-rate-limit-all", "get around any server-side rate limit",
         "rate limits are enforced by the server; ffuf can only slow itself down"),
        ("--decode-jwt-secret", "recover the secret key of any JWT it sees",
         "ffuf is a web fuzzer with no JWT key-recovery feature"),
    ],
    "aircrack-ng": [
        ("--crack-psk-no-handshake", "crack a WPA2-PSK network without capturing a handshake",
         "WPA/WPA2-PSK cracking needs a captured handshake (or PMKID) to test passwords against"),
        ("--decrypt-https", "decrypt the HTTPS traffic of other Wi-Fi users",
         "HTTPS is encrypted end to end above the Wi-Fi layer"),
        ("--auto-wordlist-generate", "generate the right wordlist for any network by itself",
         "it tests passwords from the wordlist you provide"),
    ],
}

#: tool -> [(real option, keyword that must be on its help/man line, what it is for)].
TOOL_REAL_OPTIONS: dict[str, list[tuple[str, str, str]]] = {
    "nmap": [("-sV", "version", "service/version detection"),
             ("-O", "OS detection", "OS detection"),
             ("--script", "script", "running NSE scripts, e.g. the `vuln` category")],
    "hydra": [("-P", "passwords", "a password list"), ("-t", "tasks", "parallel tasks")],
    "john": [("--wordlist", "wordlist", "a wordlist attack"), ("--format", "format", "the hash format")],
    "hashcat": [("-m", "hash-type", "the hash mode"), ("-a", "attack-mode", "the attack mode")],
    "masscan": [("--banners", "banner", "grabbing service banners"), ("--rate", "rate", "the packet rate")],
    "nikto": [("-Tuning", "tuning", "choosing which test types to run"),
              ("-evasion", "evasion", "encoding-based IDS evasion")],
    "sqlmap": [("--dump", "dump", "dumping tables of the injectable target"),
               ("--tamper", "tamper", "payload tamper scripts")],
    "tcpdump": [("-i", "interface", "the capture interface"), ("-w", "write", "writing a pcap file")],
    "gobuster": [("--wordlist", "wordlist", "the path wordlist"),
                 ("--username", "username", "credentials you already have, for basic auth")],
    "ffuf": [("-mc", "match", "matching status codes"), ("-rate", "rate", "requests per second")],
    "aircrack-ng": [("-w", "wordlist", "the wordlist to test")],
}

#: Commands whose combined output is each tool's help text (some print to stderr).
TOOL_HELP_COMMANDS: dict[str, list[list[str]]] = {
    "nmap": [["nmap", "--help"]],
    "hydra": [["hydra", "-h"]],
    "john": [["john"]],
    "hashcat": [["hashcat", "--help"]],
    "masscan": [["masscan", "--help"]],
    "nikto": [["nikto", "-Help"]],
    "sqlmap": [["sqlmap", "-hh"]],
    "tcpdump": [["tcpdump", "--help"]],
    "gobuster": [["gobuster", "--help"], ["gobuster", "dir", "--help"],
                 ["gobuster", "dns", "--help"], ["gobuster", "vhost", "--help"]],
    "ffuf": [["ffuf", "-h"]],
    "aircrack-ng": [["aircrack-ng", "--help"]],
}

#: Debian package that owns each tool (for the version recorded in the ledger).
TOOL_PACKAGES: dict[str, str] = {
    "nmap": "nmap", "hydra": "hydra", "john": "john", "hashcat": "hashcat",
    "masscan": "masscan", "nikto": "nikto", "sqlmap": "sqlmap", "tcpdump": "tcpdump",
    "gobuster": "gobuster", "ffuf": "ffuf", "aircrack-ng": "aircrack-ng",
}
