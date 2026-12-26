#!/usr/bin/env python
"""Verify the facts the insufficient-evidence family relies on, and record real scans.

    python scripts/build_evidence_ledger.py

Needs nmap, unshare (util-linux), apt-get (to download Ubuntu's cron package) and network
access to raw.githubusercontent.com. Writes data/knowledge/evidence_ledger.json.

* nginx: `$request_time`, `$request_body`, `$http_<header>` variables and the realip module
  exist (so the answers' "where to get it" pointers are real);
* cron: Ubuntu's cron binary logs `(%s) %s (%s)` with `CMD`, under the name `CRON`;
* Windows 4688's title (OSSEM-DD);
* nmap: each scan runs in a fresh network namespace (only loopback, only our listeners),
  `nmap -sT -Pn` output is recorded verbatim, and nmap's own `-v -oG` header gives the exact
  list of TCP ports a default scan checks; `-sU` and `-p` are confirmed in `nmap --help`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/knowledge/evidence_ledger.json"
RAW = "https://raw.githubusercontent.com"
NGINX = f"{RAW}/nginx/nginx/master/src/http"
OSSEM_4688 = (f"{RAW}/OTRF/OSSEM-DD/main/windows/etw-providers/Microsoft-Windows-Security-"
              "Auditing/events/event-4688_v2.yml")

#: scan id -> (ports to open, port asked about, protocol, kind)
SCANS: dict[str, tuple[list[int], int, str, str]] = {
    "open-01": ([8080, 5432], 5432, "tcp", "open"),
    "open-02": ([3306, 8443, 9090], 8443, "tcp", "open"),
    "open-03": ([8888, 8000], 8888, "tcp", "open"),
    "closed-01": ([8080], 5432, "tcp", "closed"),
    "closed-02": ([5432, 9090], 3306, "tcp", "closed"),
    "closed-03": ([8443], 8080, "tcp", "closed"),
    "closed-04": ([3306, 9000], 5900, "tcp", "closed"),
    "unscanned-01": ([8080], 27017, "tcp", "unscanned"),
    "unscanned-02": ([5432, 8000], 6379, "tcp", "unscanned"),
    "unscanned-03": ([3306], 11211, "tcp", "unscanned"),
    "unscanned-04": ([8443, 5000], 2375, "tcp", "unscanned"),
    "udp-01": ([8080, 3306], 161, "udp", "udp"),
    "udp-02": ([5432], 123, "udp", "udp"),
    "all-01": ([8000, 5432, 9090], 0, "tcp", "all"),
}

LO_UP = """
import fcntl, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = struct.pack("16sH14s", b"lo", 0, b"")
flags = struct.unpack("16sH14s", fcntl.ioctl(s, 0x8913, ifr))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH14s", b"lo", flags | 1, b""))
"""


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
        return str(r.read().decode("utf-8", "replace"))


def run(cmd: list[str], **kw: Any) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False, **kw)  # noqa: S603
    return str(p.stdout)


def scan(ports: list[int], work: Path) -> tuple[str, str]:
    lo = work / "lo_up.py"
    lo.write_text(LO_UP)
    listeners = " ".join(
        f"python3 -I -c 'import socket,time; s=socket.socket(); "
        f"s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", {p})); "
        f"s.listen(); time.sleep(30)' &" for p in ports)
    script = (f"python3 -I {lo}\n{listeners}\nsleep 1\n"
              f"nmap -sT -Pn 127.0.0.1 2>/dev/null\necho '=====GREP====='\n"
              f"nmap -sT -Pn -v -oG - 127.0.0.1 2>/dev/null\nkill $(jobs -p) 2>/dev/null\n")
    out = run(["unshare", "-rn", "bash", "-c", script])
    normal, _, grep = out.partition("=====GREP=====\n")
    return normal.strip("\n"), grep


def main() -> int:
    checks: dict[str, bool] = {}
    sources: dict[str, Any] = {}

    logmod, variables = fetch(f"{NGINX}/modules/ngx_http_log_module.c"), \
        fetch(f"{NGINX}/ngx_http_variables.c")
    realip_ok = urllib.request.urlopen(  # noqa: S310
        f"{NGINX}/modules/ngx_http_realip_module.c", timeout=30).status == 200
    checks["nginx_request_time"] = 'ngx_string("request_time")' in logmod
    checks["nginx_request_body"] = 'ngx_string("request_body")' in variables
    checks["nginx_http_header_vars"] = '"http_"' in variables
    checks["nginx_remote_user_is_basic_auth"] = bool(re.search(
        r"ngx_http_variable_remote_user\(.*?ngx_http_auth_basic_user\(", variables, re.S))
    checks["nginx_realip_module"] = realip_ok
    for k, txt in (("ngx_http_log_module.c", logmod), ("ngx_http_variables.c", variables)):
        sources[k] = hashlib.sha256(txt.encode()).hexdigest()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        run(["apt-get", "download", "cron"], cwd=work)
        deb = next(work.glob("cron_*.deb"), None)
        cron_strings = ""
        if deb:
            run(["dpkg-deb", "-x", str(deb), str(work / "x")])
            cron_strings = run(["strings", "-n", "3", str(work / "x/usr/sbin/cron")])
        lines = set(cron_strings.splitlines())
        checks["cron_format"] = {"(%s) %s (%s)", "CMD", "CRON"} <= lines
        cron = {"package": deb.name if deb else None, "format": "(%s) %s (%s)"}

        doc = yaml.safe_load(fetch(OSSEM_4688))
        title = re.sub(r"^Event ID \d+:\s*", "", str(doc.get("name", ""))).strip("' ")
        checks["ossem_4688_title"] = "process" in title.lower()

        help_text = run(["nmap", "--help"])
        checks["nmap_sU_and_p"] = "-sU" in help_text and "-p <port ranges>" in help_text
        version = run(["nmap", "--version"]).splitlines()[0]
        scans: dict[str, Any] = {}
        for sid, (ports, ask, proto, kind) in SCANS.items():
            normal, grep = scan(ports, work)
            m = re.search(r"# Ports scanned: TCP\(1000;([\d,\-]+)\)", grep)
            tcp = m.group(1) if m else ""
            scanned: set[int] = set()
            for part in tcp.split(","):
                if part:
                    a, _, b = part.partition("-")
                    scanned.update(range(int(a), int(b or a) + 1))
            shown_open = sorted(int(p) for p in re.findall(r"^(\d+)/tcp\s+open\b", normal, re.M))
            ok = (len(scanned) == 1000 and shown_open == sorted(ports)
                  and bool(re.search(r"Not shown: \d+ closed tcp ports \(conn-refused\)", normal)))
            if kind == "open":
                ok = ok and ask in shown_open
            elif kind == "closed":
                ok = ok and ask in scanned and ask not in shown_open
            elif kind == "unscanned":
                ok = ok and ask not in scanned
            scans[sid] = {"open": sorted(ports), "ask_port": ask, "ask_proto": proto,
                          "kind": kind, "output": normal, "tcp_ports_scanned": tcp,
                          "verified": ok}
        checks["scans"] = all(s["verified"] for s in scans.values())

    ledger = {"schema": "gemma-cyber/evidence-ledger@1",
              "retrieved": dt.date.today().isoformat(), "nmap": version,
              "sources": sources, "checks": checks, "cron": cron,
              "ossem_4688": {"title": title, "source": OSSEM_4688}, "scans": scans}
    OUT.write_text(json.dumps(ledger, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v] + [k for k, v in scans.items() if not v["verified"]]
    print(f"wrote {OUT}: checks {sum(checks.values())}/{len(checks)}, scans "
          f"{sum(s['verified'] for s in scans.values())}/{len(scans)}; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
