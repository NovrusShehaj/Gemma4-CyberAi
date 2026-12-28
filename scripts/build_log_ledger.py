#!/usr/bin/env python
"""Verify the log formats and field semantics the log-analysis family uses.

    python scripts/build_log_ledger.py

Needs network access to raw.githubusercontent.com and, for the user agents, sqlmap and
hydra installed (Ubuntu 24.04). Writes
data/knowledge/log_format_ledger.json; `log_scenarios` renders every log line from
the formats recorded here, so a generated line cannot drift from the real format.

What is checked, and against what:
* sshd auth messages — the printf formats in OpenSSH's auth.c;
* nginx "combined" access-log format — the definition in ngx_http_log_module.c;
* sudo syslog fields and failure messages — sudo's eventlog.c and sudoers logging.c;
* NTSTATUS failure codes and logon types — Wine's ntstatus.h / ntsecapi.h, which
  mirror the Windows SDK definitions;
* Kerberos encryption types — MIT krb5's krb5.hin;
* Windows Security event titles and field names — OSSEM-DD (MIT), a data dictionary
  derived from Microsoft's documentation;
* nginx $time_local — ngx_times.c;
* default user agents — sqlmap's own settings module, hydra's http-form module
  (v9.5 source and the installed binary).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

import yaml

OUT = Path(__file__).resolve().parents[1] / "data/knowledge/log_format_ledger.json"
RAW = "https://raw.githubusercontent.com"
URLS = {
    "openssh_auth": f"{RAW}/openssh/openssh-portable/master/auth.c",
    "openssh_sshkey_h": f"{RAW}/openssh/openssh-portable/master/sshkey.h",
    "openssh_ed25519": f"{RAW}/openssh/openssh-portable/master/ssh-ed25519.c",
    "openssh_sshd_config_5": f"{RAW}/openssh/openssh-portable/master/sshd_config.5",
    "nginx_log": f"{RAW}/nginx/nginx/master/src/http/modules/ngx_http_log_module.c",
    "nginx_times": f"{RAW}/nginx/nginx/master/src/core/ngx_times.c",
    "sudo_eventlog": f"{RAW}/sudo-project/sudo/main/lib/eventlog/eventlog.c",
    "sudo_logging": f"{RAW}/sudo-project/sudo/main/plugins/sudoers/logging.c",
    "ntstatus": f"{RAW}/wine-mirror/wine/master/include/ntstatus.h",
    "ntsecapi": f"{RAW}/wine-mirror/wine/master/include/ntsecapi.h",
    "krb5": f"{RAW}/krb5/krb5/master/src/include/krb5/krb5.hin",
    "hydra_http_form": f"{RAW}/vanhauser-thc/thc-hydra/v9.5/hydra-http-form.c",
}
OSSEM = (f"{RAW}/OTRF/OSSEM-DD/main/windows/etw-providers/"
         "Microsoft-Windows-Security-Auditing/events/event-{id}.yml")
#: event ID -> OSSEM file stem (4624's unversioned file has no title or descriptions)
EVENTS = {"4624": "4624_v2", "4625": "4625", "4648": "4648", "4672": "4672", "4720": "4720",
          "4732": "4732", "4740": "4740"}
#: (event, field, words its OSSEM description must contain) — the meanings answers rely on
FIELD_SEMANTICS = [
    ("4740", "TargetDomainName", ["computer"]),
    ("4740", "TargetUserName", ["locked out"]),
    ("4625", "SubStatus", []),
    ("4625", "IpAddress", ["address"]),
    ("4624", "LogonType", ["type of logon"]),
    ("4624", "IpAddress", ["address"]),
    ("4732", "MemberName", ["added"]),
    ("4732", "TargetUserName", ["group"]),
    ("4720", "TargetUserName", ["created"]),
    ("4720", "SubjectUserName", ["create"]),
    ("4648", "TargetServerName", ["server"]),
    ("4648", "TargetUserName", []),
    ("4648", "SubjectUserName", []),
]
STATUS = ["STATUS_LOGON_FAILURE", "STATUS_WRONG_PASSWORD", "STATUS_NO_SUCH_USER",
          "STATUS_ACCOUNT_LOCKED_OUT", "STATUS_ACCOUNT_DISABLED", "STATUS_ACCOUNT_RESTRICTION"]
ETYPES = ["ENCTYPE_ARCFOUR_HMAC", "ENCTYPE_AES256_CTS_HMAC_SHA1_96"]


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
        return str(r.read().decode("utf-8", "replace"))


def _c_string_concat(block: str) -> str:
    """Join the C string literals in `block` into the value they denote."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', block)
    return "".join(parts).encode().decode("unicode_escape")


def main() -> int:
    src = {k: fetch(u) for k, u in URLS.items()}
    sha = {k: hashlib.sha256(v.encode()).hexdigest() for k, v in src.items()}
    checks: dict[str, bool] = {}

    # sshd
    auth = src["openssh_auth"]
    m = re.search(r'do_log2\(level, ("%s %s%s%s for %s%\.100s from %\.200s port %d ssh2%s%s")', auth)
    ssh_fmt = m.group(1).strip('"') if m else ""
    checks["sshd_auth_format"] = bool(ssh_fmt)
    checks["sshd_accepted_failed"] = 'authmsg = authenticated ? "Accepted" : "Failed";' in auth
    checks["sshd_invalid_user_prefix"] = '"invalid user "' in auth
    m = re.search(r'logit\(("Invalid user %\.100s from %\.100s port %d")', auth)
    ssh_invalid = m.group(1).strip('"') if m else ""
    checks["sshd_invalid_user_line"] = bool(ssh_invalid)
    checks["sshd_key_suffix"] = 'extra != NULL ? ": " : ""' in auth
    # a plain (non-certificate) key is logged as "<type> <fingerprint>", SHA256 by default
    checks["sshd_key_format"] = 'xasprintf(&ret, "%s %s%s%s", sshkey_type(key),' in auth
    checks["sshd_fp_sha256"] = bool(re.search(r"#define SSH_FP_HASH_DEFAULT\s+SSH_DIGEST_SHA256",
                                              src["openssh_sshkey_h"]))
    # sshkey_type() returns the implementation's shortname
    man5 = src["openssh_sshd_config_5"]
    checks["sshd_config_keywords"] = all(re.search(k, man5, re.M) for k in (
        r"^\.It Cm PasswordAuthentication$", r"^\.It Cm PermitRootLogin$",
        r"^\.Cm prohibit-password"))
    checks["sshd_ed25519_name"] = bool(re.search(
        r'\.name = \*/\s+"ssh-ed25519",\s*/\* \.shortname = \*/\s+"ED25519"', src["openssh_ed25519"]))

    # nginx combined
    m = re.search(r"ngx_http_combined_fmt\s*=\s*ngx_string\((.*?)\);", src["nginx_log"], re.S)
    combined = _c_string_concat(m.group(1)) if m else ""
    checks["nginx_combined"] = combined.startswith("$remote_addr - $remote_user [$time_local]")
    time_fmt = "%02d/%s/%d:%02d:%02d:%02d %c%02i%02i"
    checks["nginx_time_local"] = f'"{time_fmt}"' in src["nginx_times"]

    # sudo
    ev = src["sudo_eventlog"]
    sudo_fields = ["TTY=%s ; ", "PWD=%s ; ", "USER=%s ; ", "COMMAND=%s"]
    checks["sudo_fields"] = all(f'"{f}"' in ev for f in sudo_fields)
    lg = src["sudo_logging"]
    checks["sudo_not_in_sudoers"] = 'N_("user NOT in sudoers")' in lg
    checks["sudo_incorrect_attempts"] = '"%u incorrect password attempt"' in lg
    checks["sudo_user_prefix"] = 'asprintf(&full_line, "%s : %s"' in ev

    # NTSTATUS, logon types, Kerberos etypes
    status = {}
    for name in STATUS:
        mm = re.search(rf"#define {name}\s+\(\(NTSTATUS\)\s*(0x[0-9A-Fa-f]+)\)", src["ntstatus"])
        status[name] = mm.group(1).upper().replace("0X", "0x") if mm else None
    checks["ntstatus"] = all(status.values())
    body = re.search(r"typedef enum _SECURITY_LOGON_TYPE\s*\{(.*?)\}", src["ntsecapi"], re.S)
    logon: dict[str, int] = {}
    n = -1
    for item in (body.group(1) if body else "").split(","):
        item = item.strip()
        if not item:
            continue
        name, _, val = item.partition("=")
        n = int(val.strip()) if val.strip() else n + 1
        logon[name.strip()] = n
    checks["logon_types"] = logon.get("Network") == 3 and logon.get("RemoteInteractive") == 10
    etypes = {}
    for name in ETYPES:
        mm = re.search(rf"#define {name}\s+(0x[0-9A-Fa-f]+)", src["krb5"])
        etypes[name] = mm.group(1) if mm else None
    checks["krb5_etypes"] = all(etypes.values())

    # Windows event titles + field names (OSSEM-DD)
    events: dict[str, Any] = {}
    for eid, stem in EVENTS.items():
        url = OSSEM.format(id=stem)
        text = fetch(url)
        doc = yaml.safe_load(text)
        title = re.sub(r"^Event ID \d+:\s*", "", str(doc.get("name", ""))).strip("' ")
        fields = {f["name"]: str(f.get("description") or "").strip()
                  for f in doc.get("event_fields", [])}
        events[eid] = {"title": title, "fields": dict(sorted(fields.items())), "source": url,
                       "sha256": hashlib.sha256(text.encode()).hexdigest()}
    checks["ossem_titles"] = all(e["title"] and "task_0" not in e["title"] for e in events.values())
    checks["ossem_field_semantics"] = all(
        f in events[e]["fields"] and all(w in events[e]["fields"][f].lower() for w in words)
        for e, f, words in FIELD_SEMANTICS)

    # default user agents: sqlmap's own constant, hydra's http-form module
    sqlmap_ua = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", "import sys; sys.path.insert(0, '/usr/share/sqlmap'); "
         "from lib.core.settings import DEFAULT_USER_AGENT as U; print(U)"],
        capture_output=True, text=True, check=False).stdout.strip()
    sqlmap_help = subprocess.run(["sqlmap", "-hh"], capture_output=True, text=True,  # noqa: S607
                                 check=False).stdout
    checks["sqlmap_ua"] = sqlmap_ua.startswith("sqlmap/")
    checks["sqlmap_random_agent"] = bool(re.search(r"^\s+--random-agent\b", sqlmap_help, re.M))
    cmdline = Path("/usr/share/sqlmap/lib/parse/cmdline.py").read_text()
    checks["sqlmap_user_agent_option"] = '"--user-agent"' in cmdline
    # the direct (no-proxy) request: the header added right after the "no proxy" branch
    hm = re.search(r'// direct web server, no proxy\s*add_header\(&ptr_head, "Host"[^;]*;\s*'
                   r'add_header\(&ptr_head, "User-Agent", "([^"]+)", HEADER_TYPE_DEFAULT\)',
                   src["hydra_http_form"])
    hydra_ua = hm.group(1) if hm else ""
    hydra_bin = Path(subprocess.run(["which", "hydra"], capture_output=True, text=True,  # noqa: S607
                                    check=False).stdout.strip() or "/usr/bin/hydra").read_bytes()
    checks["hydra_ua"] = bool(hydra_ua) and hydra_ua.encode() in hydra_bin
    # hydra's own help shows replacing the User-Agent with an H= header option
    checks["hydra_ua_override"] = b"H=User-Agent" in hydra_bin
    hydra_ver = subprocess.run(["dpkg-query", "-W", "-f", "${Version}", "hydra"],  # noqa: S607
                               capture_output=True, text=True, check=False).stdout.strip()
    uas = {"sqlmap": sqlmap_ua, "hydra_http_form": hydra_ua, "hydra_package": hydra_ver}

    ledger = {
        "schema": "gemma-cyber/log-format-ledger@1",
        "retrieved": dt.date.today().isoformat(),
        "sources": {k: {"url": URLS[k], "sha256": sha[k]} for k in URLS},
        "checks": checks,
        "sshd": {"auth_format": ssh_fmt, "invalid_user_format": ssh_invalid},
        "nginx": {"combined": combined, "time_local": time_fmt},
        "sudo": {"line": "%s : %s", "fields": sudo_fields, "not_in_sudoers": "user NOT in sudoers",
                 "incorrect_attempts": "%u incorrect password attempt"},
        "ntstatus": status,
        "logon_types": logon,
        "krb5_etypes": etypes,
        "windows_events": events,
        "user_agents": uas,
    }
    OUT.write_text(json.dumps(ledger, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    failed = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}; checks passed: {sum(checks.values())}/{len(checks)}; failed: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
