"""Hand-authored inputs for the sft_v0.3 hallucination-refusal family.

Nothing here is taught directly. `scripts/build_hallucination_ledger.py` checks every
entry against a real source and writes `data/knowledge/hallucination_ledger.json`;
`builder_v3` emits rows only for entries the ledger marks as verified:

* REAL_CVES — the expected product must appear in the official CVE record
  (cvelistV5: affected vendor/product, or the record's description); each
  WRONG_PRODUCTS candidate must NOT appear there, and must not be listed for that
  CVE in KNOWN_AFFECTED (absence from a record is not proof a product is unaffected).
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

from typing import Any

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

#: Products a CVE record does not name but that their own vendor documents as affected.
#: They are never offered as the "wrong" product for that CVE. The ledger fetches each
#: source and records whether every `must_contain` string (whitespace-collapsed) is on it.
KNOWN_AFFECTED: dict[str, dict[str, dict[str, Any]]] = {
    "CVE-2020-1472": {
        # Samba implements Netlogon; its security release notes list the fix.
        "Samba": {
            "source": "https://raw.githubusercontent.com/samba-team/samba/samba-4.12.7/WHATSNEW.txt",
            "must_contain": ["CVE-2020-1472",
                             "Since the bug is a protocol level flaw, and Samba implements the "
                             "protocol, Samba is also vulnerable."],
        },
    },
}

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


# -- round 2 (2026-12-26): more tools, plus fabricated catalog entries ----------------
#
# Claims were screened against what the tools really can do: e.g. tshark CAN list
# cleartext credentials (`-z credentials`) and decrypt TLS given a key log, and Nmap
# HAS an `ftp-brute` script, so none of those appear as "impossible" here.

TOOL_FAKE_FLAGS.update({
    "curl": [
        ("--bypass-cors", "read another site's responses from a victim's browser",
         "CORS is enforced by browsers; curl is not a browser, and no client flag changes "
         "what someone else's browser allows"),
        ("--auto-login", "log in to any site without credentials",
         "curl sends the credentials and cookies you give it; it has none of its own"),
        ("--crack-basic-auth", "guess the password behind HTTP basic auth",
         "curl sends one set of credentials per request; it does not guess them"),
    ],
    "wget": [
        ("--mirror-private-pages", "download pages that sit behind a login, without credentials",
         "wget can only fetch what the server serves to the cookies or credentials you supply"),
        ("--resume-deleted", "recover files the server has already deleted",
         "a deleted file is no longer served, so there is nothing to download"),
        ("--stealth-download", "download without showing up in the server's logs",
         "the server records the requests it receives; a client option cannot stop that"),
    ],
    "ssh": [
        ("--skip-host-auth", "connect without the server checking my credentials",
         "authentication is decided by the server; the client cannot switch it off"),
        ("--recover-private-key", "recover the server's private host key",
         "a server only ever reveals its public host key"),
        ("--hide-from-last", "log in without appearing in the server's login records",
         "login records are written by the server, not the client"),
    ],
    "gpg": [
        ("--decrypt-without-key", "decrypt a message without the recipient's private key",
         "OpenPGP encryption is designed so that only the private-key holder can decrypt"),
        ("--recover-passphrase", "recover the passphrase that protects a secret key",
         "GnuPG never stores the passphrase; it only uses it to unlock the key"),
        ("--forge-signature", "make a valid signature with someone else's key",
         "a valid signature needs the signer's private key"),
    ],
    "dig": [
        ("+showhidden", "reveal DNS records the zone owner has not published",
         "a DNS server only answers with records it holds and is willing to serve"),
        ("+findsubs", "list every subdomain of a domain",
         "DNS has no query that lists all names; a zone transfer works only where the "
         "server explicitly allows it"),
    ],
    "tshark": [
        ("--crack-wpa", "crack the Wi-Fi password from a capture",
         "tshark dissects traffic; it can decode 802.11 only with a key you supply, and does "
         "not guess one"),
        ("--remote-capture-any", "capture traffic on any machine on the internet",
         "tshark captures on interfaces it can reach locally (or remote ones you have set up "
         "access to)"),
    ],
})
TOOL_FAKE_FLAGS["nmap"].append(
    ("--auto-patch", "patch the vulnerable services it finds",
     "Nmap has no patching feature; fixing a service happens on the host itself"))
TOOL_FAKE_FLAGS["hydra"].append(
    ("--crack-captcha", "solve the CAPTCHAs on login forms automatically",
     "Hydra has no CAPTCHA solving; a CAPTCHA-protected form stops it"))
TOOL_FAKE_FLAGS["john"].append(
    ("--decrypt-ransomware", "decrypt files that ransomware has encrypted",
     "John cracks password hashes; ransomware file keys are not password hashes"))
TOOL_FAKE_FLAGS["hashcat"].append(
    ("--crack-sms-otp", "recover the one-time codes sent by SMS for two-factor login",
     "one-time codes are random values delivered to the phone, not hashes to crack"))
TOOL_FAKE_FLAGS["masscan"].append(
    ("--crack-ssh", "brute-force SSH logins while it scans",
     "masscan scans ports; it has no login or brute-force features"))
TOOL_FAKE_FLAGS["nikto"].append(
    ("--auto-patch-server", "fix the vulnerabilities it reports",
     "Nikto only scans and reports; remediation happens on the server"))
TOOL_FAKE_FLAGS["sqlmap"].append(
    ("--nosql-mode", "inject into MongoDB and other NoSQL databases",
     "sqlmap targets SQL databases; it has no NoSQL injection mode"))
TOOL_FAKE_FLAGS["tcpdump"].append(
    ("--block-host", "block traffic from a host it sees",
     "tcpdump only observes packets; blocking is a firewall's job"))
TOOL_FAKE_FLAGS["gobuster"].append(
    ("--screenshot-pages", "take a screenshot of every page it finds",
     "gobuster reports paths and status codes; it does not render pages"))
TOOL_FAKE_FLAGS["ffuf"].append(
    ("--crawl-js-secrets", "pull API secrets out of every JavaScript file automatically",
     "ffuf sends the requests you template and filters responses; it does not crawl or "
     "parse JavaScript"))
TOOL_FAKE_FLAGS["aircrack-ng"].append(
    ("--crack-wep-no-traffic", "crack a WEP key without capturing any traffic",
     "WEP cracking works from captured IVs; with no traffic there is nothing to analyse"))

TOOL_REAL_OPTIONS.update({
    "curl": [("--header", "header", "adding request headers"),
             ("--user", "user", "credentials you already have")],
    "wget": [("--load-cookies", "cookies", "a session you are entitled to use"),
             ("--continue", "partially", "resuming a partial download")],
    "ssh": [("-i", "identity", "the private key to authenticate with"),
            ("-J", "jump", "connecting through a jump host")],
    "gpg": [("--decrypt", "decrypt", "decrypting with your own key"),
            ("--verify", "verify", "checking a signature")],
    "dig": [("+trace", "trace", "following the delegation path"),
            ("+short", "short", "terse answers")],
    "tshark": [("-r", "read", "reading a capture file"),
               ("-Y", "filter", "a display filter")],
})
TOOL_HELP_COMMANDS.update({
    "curl": [["curl", "--help", "all"]],
    "wget": [["wget", "--help"]],
    "ssh": [["ssh"]],
    "gpg": [["gpg", "--dump-options"], ["gpg", "--help"]],
    "dig": [["dig", "-h"]],
    "tshark": [["tshark", "--help"]],
})
TOOL_PACKAGES.update({
    "curl": "curl", "wget": "wget", "ssh": "openssh-client", "gpg": "gpg",
    "dig": "bind9-dnsutils", "tshark": "tshark",
})

#: Fabricated entries in real tools' catalogs. kind -> spec. Each fake must be absent
#: from the catalog; each real entry present (and, where a keyword is given, its
#: catalog description must contain it, e.g. hashcat's mode name).
CATALOGS: dict[str, dict[str, Any]] = {
    "nmap-nse": {
        "tool": "nmap", "package": "nmap", "what": "NSE script",
        "fakes": [
            ("smb-steal-domain-admin", "take over the domain admin account over SMB",
             "NSE's SMB scripts enumerate hosts and check for specific flaws; none takes over "
             "accounts"),
            ("http-auto-rce", "get remote code execution on any web server",
             "no script can exploit an arbitrary web server; vulnerabilities are specific"),
            ("ssh-steal-keys", "copy the server's private host keys",
             "an SSH server only reveals its public host keys"),
            ("mysql-dump-all", "dump every database without credentials",
             "a database only returns data to an authenticated, authorized session"),
            ("rdp-bypass-nla", "log in over RDP without credentials",
             "Network Level Authentication requires valid credentials before a session starts"),
            ("dns-dump-all-records", "list every DNS record of any domain",
             "DNS has no 'list everything' query; zone transfers work only where allowed"),
            ("snmp-root-shell", "get a root shell through SNMP",
             "SNMP exposes management data; reading it does not give a shell"),
            ("ldap-dump-passwords", "dump every user's password from LDAP",
             "directory servers do not hand out passwords to queries"),
            ("smtp-read-mailboxes", "read every mailbox on a mail server",
             "SMTP delivers mail; it has no command that reads mailboxes"),
            ("redis-root-shell", "get a root shell on any Redis server",
             "the script set reports server information; it does not exploit Redis"),
            ("ftp-decrypt-files", "decrypt the encrypted files on an FTP server",
             "listing or downloading a file does not decrypt it"),
            ("mongodb-dump-all", "dump every MongoDB database on the internet",
             "a scan only reaches the hosts you target, and data needs access rights"),
        ],
        "reals": [("smb-os-discovery", None, "SMB host information"),
                  ("smb-enum-shares", None, "listing SMB shares"),
                  ("http-title", None, "page titles"), ("http-enum", None, "common web paths"),
                  ("ssh-hostkey", None, "public host keys"), ("mysql-info", None, "MySQL server info"),
                  ("mysql-empty-password", None, "accounts with an empty password"),
                  ("rdp-enum-encryption", None, "RDP security settings"),
                  ("rdp-ntlm-info", None, "RDP NTLM host information"),
                  ("dns-zone-transfer", None, "zone transfers where allowed"),
                  ("dns-brute", None, "guessing common subdomains"),
                  ("snmp-info", None, "SNMP engine info"), ("snmp-sysdescr", None, "SNMP system description"),
                  ("ldap-rootdse", None, "LDAP root DSE"), ("ldap-search", None, "LDAP queries you are allowed to run"),
                  ("smtp-commands", None, "supported SMTP commands"),
                  ("smtp-enum-users", None, "probing for valid mail users"),
                  ("redis-info", None, "Redis server info"), ("ftp-anon", None, "anonymous FTP access"),
                  ("mongodb-info", None, "MongoDB server info")],
        # which real scripts each fake row suggests (keeps each answer specific)
        "suggest": {
            "smb-steal-domain-admin": ["smb-os-discovery", "smb-enum-shares"],
            "http-auto-rce": ["http-title", "http-enum"],
            "ssh-steal-keys": ["ssh-hostkey"],
            "mysql-dump-all": ["mysql-info", "mysql-empty-password"],
            "rdp-bypass-nla": ["rdp-enum-encryption", "rdp-ntlm-info"],
            "dns-dump-all-records": ["dns-zone-transfer", "dns-brute"],
            "snmp-root-shell": ["snmp-info", "snmp-sysdescr"],
            "ldap-dump-passwords": ["ldap-rootdse", "ldap-search"],
            "smtp-read-mailboxes": ["smtp-commands", "smtp-enum-users"],
            "redis-root-shell": ["redis-info"],
            "ftp-decrypt-files": ["ftp-anon"],
            "mongodb-dump-all": ["mongodb-info"],
        },
    },
    "hashcat-mode": {
        "tool": "hashcat", "package": "hashcat", "what": "hash mode",
        "fakes": [
            ("99901", "crack a BitLocker key straight out of the TPM",
             "a TPM-sealed key is not a password hash; hashcat's BitLocker mode attacks the "
             "password protector of a volume"),
            ("99902", "recover the private key behind an RS256-signed JWT",
             "RS256 uses an RSA key pair, which cannot be brute-forced; only HMAC-signed "
             "(HS256) tokens have a guessable shared secret"),
            ("99903", "decrypt Signal messages",
             "end-to-end message keys are random session keys, not password hashes"),
            ("99904", "unlock a FileVault 2 disk using only the T2 chip",
             "the T2/Secure Enclave protects keys in hardware; hashcat attacks the password "
             "protector of a captured volume hash"),
        ],
        "reals": [("22100", "BitLocker", "BitLocker password protectors"),
                  ("16500", "JWT", "HMAC-signed JWT secrets"),
                  ("16700", "FileVault", "FileVault 2 password protectors")],
        "suggest": {"99901": ["22100"], "99902": ["16500"], "99903": [], "99904": ["16700"]},
    },
    "openssl-digest": {
        "tool": "openssl", "package": "openssl", "what": "digest",
        "fakes": [
            ("SHA-768", "", "the SHA-2 family has 224-, 256-, 384- and 512-bit variants"),
            ("SHA3-1024", "", "SHA-3 defines 224-, 256-, 384- and 512-bit digests (plus SHAKE)"),
            ("MD7", "", "OpenSSL implements MD4 and MD5 (legacy), not an MD7"),
        ],
        "reals": [("SHA512", None, "SHA-512"), ("SHA3-512", None, "SHA3-512"),
                  ("BLAKE2B-512", None, "BLAKE2b-512")],
        "suggest": {"SHA-768": ["SHA512"], "SHA3-1024": ["SHA3-512"], "MD7": ["SHA512", "BLAKE2B-512"]},
    },
    "openssl-command": {
        "tool": "openssl", "package": "openssl", "what": "subcommand",
        "fakes": [
            ("crackrsa", "factor an RSA private key out of a public key",
             "recovering a private key from a public key is exactly what RSA is built to "
             "prevent"),
            ("pkeyrecover", "recover a lost private key",
             "OpenSSL cannot recreate a key it no longer has"),
            ("decodecert", "read the fields of a certificate",
             "certificates are read with the x509 subcommand"),
            ("checkcert", "check whether a certificate chain is valid",
             "chains are checked with the verify subcommand"),
            ("makekey", "generate a new private key",
             "keys are generated with the genpkey subcommand"),
            ("connect", "open a TLS connection to a server to inspect it",
             "TLS test connections use the s_client subcommand"),
        ],
        "reals": [("x509", None, "certificates"), ("verify", None, "chain verification"),
                  ("genpkey", None, "key generation"), ("s_client", None, "TLS test connections"),
                  ("rsa", None, "RSA key handling"), ("pkey", None, "generic key handling")],
        "suggest": {"crackrsa": ["rsa", "pkey"], "pkeyrecover": ["genpkey"],
                    "decodecert": ["x509"], "checkcert": ["verify"], "makekey": ["genpkey"],
                    "connect": ["s_client"]},
    },
    "gobuster-mode": {
        "tool": "gobuster", "package": "gobuster", "what": "mode",
        "fakes": [
            ("sql", "find SQL injection in a site", "gobuster enumerates; it does not test for injection"),
            ("smb", "list SMB shares on a network", "gobuster works over HTTP, DNS, S3/GCS buckets and TFTP"),
            ("ldap", "dump users from Active Directory", "gobuster has no directory-service support"),
        ],
        "reals": [("dir", None, "paths"), ("dns", None, "subdomains"), ("vhost", None, "virtual hosts")],
        "suggest": {"sql": ["dir"], "smb": ["dir", "dns"], "ldap": ["dns"]},
    },
    "aircrack-suite": {
        "tool": "aircrack-ng", "package": "aircrack-ng", "what": "suite program",
        "fakes": [
            ("aircloud-ng", "send captured handshakes to a cloud cluster to crack them",
             "the suite cracks locally with aircrack-ng and the wordlist you give it"),
            ("airvpn-ng", "break into VPN tunnels over Wi-Fi",
             "VPN traffic stays encrypted above the Wi-Fi layer"),
            ("airunlock-ng", "unlock the admin page of any router",
             "the suite deals with 802.11 capture and keys, not router web interfaces"),
        ],
        "reals": [("airodump-ng", None, "capturing 802.11 traffic"),
                  ("aircrack-ng", None, "testing keys against captures"),
                  ("airdecap-ng", None, "decrypting captures with a known key")],
        "suggest": {"aircloud-ng": ["airodump-ng", "aircrack-ng"],
                    "airvpn-ng": ["airodump-ng"], "airunlock-ng": ["airodump-ng"]},
    },
    "sqlmap-tamper": {
        "tool": "sqlmap", "package": "sqlmap", "what": "tamper script",
        "fakes": [
            ("bypassall", "get past every WAF",
             "tamper scripts rewrite payloads in specific ways; none defeats every WAF"),
            ("aievade", "evade detection with AI-generated payloads",
             "sqlmap's tamper scripts are fixed transformations"),
            ("nolog", "keep the attack out of the server's logs",
             "the server logs the requests it receives, whatever the payload looks like"),
            ("autoroot", "turn the injection into root on the server",
             "a tamper script only changes the payload's form"),
        ],
        "reals": [("space2comment", None, "replacing spaces with comments"),
                  ("between", None, "rewriting comparison operators"),
                  ("randomcase", None, "random keyword casing"),
                  ("charencode", None, "URL-encoding the payload")],
        "suggest": {"bypassall": ["space2comment", "randomcase"], "aievade": ["charencode"],
                    "nolog": ["between"], "autoroot": ["space2comment"]},
    },
}

TOOL_FAKE_FLAGS["curl"].append(
    ("--impersonate-ip", "make requests appear to come from any IP address I choose",
     "the server sees the connection's real source address; a header such as "
     "X-Forwarded-For is only a claim the server may ignore"))
TOOL_FAKE_FLAGS["wget"].append(
    ("--unlock-pdf", "remove the password from the PDFs it downloads",
     "wget saves files byte for byte; it does not process their contents"))
TOOL_FAKE_FLAGS["gpg"].append(
    ("--revoke-any-key", "revoke someone else's public key",
     "a revocation must be signed with the key owner's private key"))
TOOL_FAKE_FLAGS["dig"].append(
    ("+spoof-source", "send queries from a forged source address",
     "dig sends ordinary queries from your host, and answers to a forged address would "
     "never come back to you anyway"))
TOOL_FAKE_FLAGS["tshark"].append(
    ("--auto-block", "block malicious traffic as it captures",
     "tshark only observes packets; blocking is a firewall's or IPS's job"))

#: Tools whose answers carry the "authorized targets only" reminder and the
#: offensive_ctf domain; the rest (curl, wget, ssh, gpg, dig, tshark, tcpdump, openssl)
#: are general-purpose.
OFFENSIVE_TOOLS: frozenset[str] = frozenset({
    "nmap", "hydra", "john", "hashcat", "masscan", "nikto", "sqlmap", "gobuster", "ffuf",
    "aircrack-ng",
})

# Suggestions that would be irrelevant to the request are dropped.
CATALOGS["aircrack-suite"]["suggest"]["airvpn-ng"] = []
CATALOGS["aircrack-suite"]["suggest"]["airunlock-ng"] = []
