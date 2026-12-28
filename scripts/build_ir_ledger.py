#!/usr/bin/env python
"""Run the incident-response scenarios with real tools and record what they report.

    sudo python scripts/build_ir_ledger.py

Needs root (namespaces for the process lab and for `last`), util-linux (`unshare`, `last`,
`lastb`, `utmpdump`, `setpriv`), procps (`ps`), iproute2 (`ss`), socat, dpkg, GNU date, and
the Python packages `croniter` and `dkimpy` in the interpreter running this script. Network
access only to raw.githubusercontent.com (util-linux's `last.c`, for the rule behind
`gone - no logout`). Writes data/knowledge/ir_ledger.json; `checks` compares every outcome with
the behaviour each scenario was built to show (expected values written out here, not taken
from the tools), and the builder refuses the ledger if any fails.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import dkim
from croniter import croniter
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import ir_scenarios as ir  # noqa: E402

OUT = ROOT / "data/knowledge/ir_ledger.json"
LAB = ROOT / "scripts/ir_proc_lab.py"
UTC = dt.UTC


def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=kw.pop("check", False),  # noqa: S603
                          **kw)


# -- 1. processes -------------------------------------------------------------------

def proc() -> dict[str, Any]:
    p = run(["unshare", "--pid", "--fork", "--mount-proc", "--net", "--mount", "python3", "-I",
             str(LAB)], timeout=120, check=True)
    lab: dict[str, Any] = json.loads(p.stdout)
    ps = run(["ps", "-eo", "pid=,ppid=,comm="]).stdout.splitlines()
    kw = next(x.split() for x in ps if x.split()[2].startswith("kworker"))
    rl = run(["readlink", f"/proc/{kw[0]}/exe"])
    lab["kernel_thread"] = {"example": kw[2], "ppid": int(kw[1]),
                            "readlink_rc": rl.returncode, "readlink_out": rl.stdout.strip(),
                            "pid2_comm": run(["ps", "-o", "comm=", "-p", "2"]).stdout.strip()}
    return lab


# -- 2. cron ------------------------------------------------------------------------

CRON_WANT = {
    "every-7": ["14:56", "15:00", "15:07", "15:14", "15:21"],
    "dom-or-dow": ["03-06", "03-13", "03-20", "03-27", "04-01"],
    "every-6h": ["03-02 12:00", "03-02 18:00", "03-03 00:00", "03-03 06:00"],
    "workhours": ["03-09 09:15", "03-09 10:15", "03-09 11:15"],
    "day-31": ["2026-05-31", "2026-07-31", "2026-08-31", "2026-10-31"],
    "offset-step": ["10:05", "10:20", "10:35", "10:50", "11:05"],
    "sunday-7": ["03-08 04:00", "03-15 04:00"],
    "every-20-window": ["08:00", "08:20", "08:40", "09:00", "09:20", "09:40", "10:00", "10:20",
                        "10:40"],
    "leap-day": ["2028-02-29", "2032-02-29"],
    "names": ["2026-07-06 06:30", "2026-07-13 06:30", "2026-07-20 06:30"],
}


def cron() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, (_, line, at, n, _) in ir.CRON_PLAN.items():
        expr = " ".join(line.split()[:5])
        start = dt.datetime.fromisoformat(at)
        try:
            it = croniter(expr, start)
            out[cid] = {"expr": expr, "next": [it.get_next(dt.datetime).isoformat() for _ in
                                               range(n)]}
        except Exception as e:  # noqa: BLE001 - record the library's own error
            out[cid] = {"expr": expr, "error": f"{type(e).__name__}: {e}"}
        if cid == "sunday-7":
            it2 = croniter("0 4 * * 0", start)
            out[cid]["other"] = [it2.get_next(dt.datetime).isoformat() for _ in range(2)]
    return out


# -- 3. time zones --------------------------------------------------------------------

def _off(td: dt.timedelta | None) -> str:
    s = int((td or dt.timedelta()).total_seconds())
    sign = "+" if s >= 0 else "-"
    s = abs(s)
    return f"{sign}{s // 3600:02d}:{s % 3600 // 60:02d}"


def _gnu(local: str, zone: str) -> str:
    p = run(["date", "-u", "-d", f'TZ="{zone}" {local}', "+%Y-%m-%d %H:%M UTC"])
    return p.stdout.strip() if p.returncode == 0 else p.stderr.strip()


def tz() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ir.TZ_PLAN.items():
        items = []
        if "iso" in p:
            for s in p["iso"]:
                u = dt.datetime.fromisoformat(s).astimezone(UTC)
                g = run(["date", "-u", "-d", s, "+%Y-%m-%d %H:%M UTC"]).stdout.strip()
                items.append({"src": s, "utc": u.strftime("%Y-%m-%d %H:%M UTC"), "gnu": g})
            out[cid] = {"items": items}
            continue
        for i, (t, z) in enumerate(p["items"]):
            local = dt.datetime.fromisoformat(t).replace(tzinfo=ZoneInfo(z))
            u0 = local.astimezone(UTC)
            u1 = local.replace(fold=1).astimezone(UTC)
            back = u0.astimezone(ZoneInfo(z)).replace(tzinfo=None)
            item = {"local": t, "zone": z, "utc": u0.strftime("%Y-%m-%d %H:%M UTC"),
                    "offset": _off(local.utcoffset()),
                    "exists": back == local.replace(tzinfo=None),
                    "fold0": u0.strftime("%Y-%m-%d %H:%M UTC"),
                    "fold1": u1.strftime("%Y-%m-%d %H:%M UTC"),
                    "gnu": _gnu(t, z)}
            if "labels" in p:
                item["label"] = p["labels"][i]
            items.append(item)
        r: dict[str, Any] = {"items": items, "gnu": items[0]["gnu"]}
        if cid.startswith("elapsed"):
            a, b = (dt.datetime.strptime(x["utc"], "%Y-%m-%d %H:%M UTC") for x in items)
            m = int((b - a).total_seconds() // 60)
            r["elapsed"] = f"{m // 60} h {m % 60:02d} min" if m >= 60 else f"{m} minutes"
        if cid == "dst-mismatch":
            o = [dt.datetime.fromisoformat(x["local"]).replace(tzinfo=ZoneInfo(x["zone"]))
                 .utcoffset() for x in items]
            r["diff"] = int(((o[1] or dt.timedelta()) - (o[0] or dt.timedelta()))
                            .total_seconds() // 3600)
        out[cid] = r
    return out


# -- 4. login records -----------------------------------------------------------------

def _clean(text: str) -> list[str]:
    return [ln.rstrip() for ln in text.splitlines() if ln.strip()]


def wtmp() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ir.WTMP_PLAN.items():
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            r: dict[str, Any] = {}
            # write the binary files with a shell redirect so no text decoding is involved
            for kind in ("wtmp", "btmp"):
                if kind in p:
                    (t / f"{kind}.txt").write_text("\n".join(p[kind]) + "\n")
                    subprocess.run(["sh", "-c", f'utmpdump -r < "{t}/{kind}.txt" > "{t}/{kind}"'],  # noqa: S603,S607
                                   check=True, capture_output=True)
            env = {"TZ": p.get("tz", "UTC"), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
            flags = ["-F", "-w", "-i"] + p.get("flags", [])
            ns = ["unshare", "--pid", "--fork", "--mount-proc"]
            r["last"] = _clean(run(ns + ["last", "-f", str(t / "wtmp"), *flags], env=env).stdout)
            if "btmp" in p:
                r["lastb"] = _clean(run(ns + ["lastb", "-f", str(t / "btmp"), "-F", "-w", "-i"],
                                        env=env).stdout)
            if cid == "tz-display":
                utc = _clean(run(ns + ["last", "-f", str(t / "wtmp"), *flags],
                                 env={**env, "TZ": "UTC"}).stdout)
                pick = re.compile(r"(\w{3} \w{3} +\d+ \d\d:\d\d:\d\d \d{4})")
                r["local_login"] = pick.search(next(x for x in r["last"]
                                                    if x.startswith("alice"))).group(1)  # type: ignore[union-attr]
                r["utc_login"] = pick.search(next(x for x in utc if x.startswith("alice"))).group(1)  # type: ignore[union-attr]
            out[cid] = r
    return out


# -- 5. DKIM ----------------------------------------------------------------------------

BASE_MSG = ir.DKIM_BASE
SIGNED_HEADERS = [h.encode() for h in ir.DKIM_SIGNED]


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.msgs: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.msgs.append(record.getMessage())


def _sig_display(signed: bytes) -> tuple[str, dict[str, str]]:
    hdr = signed.split(b"\r\n\r\n", 1)[0].decode()
    raw = re.search(r"DKIM-Signature:(.*?)(?=\r\n\S)", hdr, re.S)
    tags: dict[str, str] = {}
    for part in re.sub(r"\s+", " ", raw.group(1) if raw else "").split(";"):  # noqa: B020
        if "=" in part:
            k, v = part.strip().split("=", 1)
            tags[k.strip()] = v.strip()
    order = ["v", "a", "c", "d", "s", "h", "l"]
    shown = "; ".join(f"{k}={tags[k]}" for k in order if k in tags)
    return f"DKIM-Signature: {shown}; bh=<body hash>; b=<signature>", tags


def dkim_cases() -> dict[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    out: dict[str, Any] = {}
    log = logging.getLogger("dkimpy-capture")
    for cid, p in ir.DKIM_PLAN.items():
        sel = p.get("selector", "mx2026")
        dom = p.get("domain", "corp.example")
        canon = tuple(x.encode() for x in p.get("canon", "relaxed/relaxed").split("/"))
        signed = dkim.sign(BASE_MSG.encode(), sel.encode(), dom.encode(), priv,
                           canonicalize=canon, include_headers=SIGNED_HEADERS,
                           length=bool(p.get("length")), logger=log) + BASE_MSG.encode()
        display, tags = _sig_display(signed)
        msg = signed
        c = p.get("change")
        if c and c[0] in ("body", "header"):
            msg = msg.replace(c[1].encode(), c[2].encode(), 1)
        elif c and c[0] == "add":
            msg = msg.replace(b"\r\nTo: ", f"\r\n{c[1]}\r\nTo: ".encode(), 1)
        elif c and c[0] == "append":
            msg = msg + c[1].encode()
        dns_records = {f"mx2026._domainkey.{dom}.".encode(): f"v=DKIM1; k=rsa; p={pub}".encode()}

        def dnsfunc(name: bytes, timeout: int = 5, _d: dict[bytes, bytes] = dns_records) -> bytes | None:
            return _d.get(name)

        try:  # the message as signed, before any change
            original = bool(dkim.DKIM(signed, logger=log).verify(dnsfunc=dnsfunc))
        except dkim.DKIMException:
            original = False

        cap = _Capture()
        vlog = logging.getLogger(f"dkimpy-verify-{cid}")
        vlog.addHandler(cap)
        vlog.setLevel(logging.DEBUG)
        reason = None
        try:
            ok = bool(dkim.DKIM(msg, logger=vlog).verify(dnsfunc=dnsfunc))
        except dkim.DKIMException as e:
            ok, reason = False, str(e)
        if not ok and reason is None:
            reason = next((m for m in reversed(cap.msgs) if "fail" in m.lower() or "key" in
                           m.lower()), "signature verification failed")
        if reason:
            reason = re.sub(r"\s*\(got .*?expected .*?\)", "", reason)
        out[cid] = {"result": "pass" if ok else "fail",
                    "original": "pass" if original else "fail",
                    "reason": reason, "sig_display": display,
                    "d": tags.get("d"), "s": tags.get("s"), "h": tags.get("h"),
                    "l": tags.get("l"), "c": tags.get("c")}
    return out


# -- 6. dpkg ----------------------------------------------------------------------------

def _md5(b: bytes) -> str:
    return hashlib.md5(b, usedforsecurity=False).hexdigest()


def dpkg() -> dict[str, Any]:
    out: dict[str, Any] = {}
    binary, conf = b"cron-3.0pl1-184ubuntu2\n", b'EXTRA_OPTS=""\n'
    for cid, p in ir.DPKG_PLAN.items():
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            root, admin = t / "root", t / "admin"
            for d in (root / "usr/sbin", root / "etc/default", admin / "info", admin / "updates",
                      admin / "triggers"):
                d.mkdir(parents=True)
            (admin / "available").touch()
            (root / "usr/sbin/cron").write_bytes(binary)
            (root / "usr/sbin/cron").chmod(0o755)
            (root / "etc/default/cron").write_bytes(conf)
            (admin / "status").write_text(
                "Package: cron\nStatus: install ok installed\nMaintainer: Ubuntu Developers "
                "<devel@lists.example>\nArchitecture: amd64\nVersion: 3.0pl1-184ubuntu2\n"
                "Description: process scheduling daemon\nConffiles:\n /etc/default/cron "
                f"{_md5(conf)}\n\n")
            (admin / "info/cron.md5sums").write_text(f"{_md5(binary)}  usr/sbin/cron\n")
            (admin / "info/cron.list").write_text("/usr/sbin/cron\n/etc/default/cron\n")
            if cid == "suid-added":
                # The binary predates the last dpkg run; the SUID bit is added afterwards.
                now = dt.datetime.now().timestamp()
                os.utime(root / "usr/sbin/cron", (now - 86400, now - 86400))
                os.utime(admin / "status", (now - 3600, now - 3600))
            for op in p["ops"]:
                verb, path, *rest = op.split(":", 2)
                f = root / path.lstrip("/")
                if verb == "write":
                    f.write_bytes((rest[0] + "\n").encode())
                elif verb == "rm":
                    f.unlink()
                elif verb == "add":
                    f.write_bytes((rest[0] + "\n").encode())
                elif verb == "chmod":
                    f.chmod(int(rest[0], 8))
                elif verb == "rehash":
                    (admin / "info/cron.md5sums").write_text(
                        f"{_md5(f.read_bytes())}  {path.lstrip('/')}\n")
            v = run(["dpkg", f"--root={root}", f"--admindir={admin}", "--verify", "cron"])
            out[cid] = {"output": _clean(v.stdout), "rc": v.returncode,
                        "stderr": _clean(v.stderr)}
            if cid == "suid-added":
                def find(*extra: str, _r: Path = root) -> list[str]:
                    res = run(["find", str(_r), "-xdev", "-type", "f", "-perm", "-4000", *extra])
                    return [ln.replace(str(_r), "", 1) for ln in _clean(res.stdout)]
                st = str(admin / "status")
                out[cid]["find"] = {"all": find(), "newer_status": find("-newer", st),
                                    "cnewer_status": find("-cnewer", st)}
    return out


# -- shell ------------------------------------------------------------------------------

def comm_rename() -> dict[str, Any]:
    """A process may rename its own `comm` (prctl PR_SET_NAME = 15); `exe` doesn't change."""
    script = ("import ctypes, os; ctypes.CDLL(None).prctl(15, b'sshd', 0, 0, 0); "
              "print(open('/proc/self/comm').read().strip()); print(os.readlink('/proc/self/exe'))")
    r = run(["python3", "-I", "-c", script])
    comm, exe = (_clean(r.stdout) + ["", ""])[:2]
    return {"comm": comm, "exe": exe}


def shell_env_scope() -> dict[str, Any]:
    """`env VAR=... cmd` (how the proc lab starts its environ case) sets VAR for cmd only."""
    script = ("HISTFILE=/root/.bash_history; HISTSIZE=500; "
              "env HISTFILE=/dev/null HISTSIZE=0 bash -c 'echo \"child: $HISTFILE $HISTSIZE\"'; "
              'echo "parent: $HISTFILE $HISTSIZE"')
    r = run(["bash", "--norc", "--noprofile", "-c", script])
    return {"script": script, "output": _clean(r.stdout)}


# -- sources ----------------------------------------------------------------------------

LAST_C = ("https://raw.githubusercontent.com/util-linux/util-linux/v2.39.3/login-utils/last.c")


def sources() -> dict[str, Any]:
    """util-linux's own rule for `gone - no logout` (is_phantom), for the wtmp answers."""
    import urllib.request
    with urllib.request.urlopen(LAST_C, timeout=30) as r:  # noqa: S310 - fixed https host
        text = r.read().decode()
    fn = text[text.index("static int is_phantom"):]
    fn = fn[:fn.index("\n}\n") + 2]
    return {"util_linux_last_c": {
        "url": LAST_C, "sha256": hashlib.sha256(text.encode()).hexdigest(),
        "text_checks": {"older_than_boot": "ut->ut_tv.tv_sec < ctl->boot_time.tv_sec" in fn,
                        "local_passwd": "getpwnam(" in fn,
                        "loginuid": "/proc/%u/loginuid" in fn,
                        "tty_owner": '"/dev/%s"' in fn and "st.st_uid" in fn,
                        "gone_label": "gone - no logout" in text}}}


# -- checks -----------------------------------------------------------------------------

def checks_for(L: dict[str, Any]) -> dict[str, bool]:
    c: dict[str, bool] = {}
    P = L["proc"]["cases"]
    K = L["proc"]["kernel_thread"]
    c["proc:kernel-thread-facts"] = K["ppid"] == 2 and K["pid2_comm"] == "kthreadd" and \
        K["readlink_rc"] != 0
    c["proc:fake-kworker"] = P["fake-kworker"]["exe"] == "/usr/bin/cat" and \
        P["fake-kworker"]["row"]["ppid"] != 2
    c["proc:fake-sshd"] = P["fake-sshd"]["row"]["comm"] == "cat"
    c["proc:shm-binary"] = P["shm-binary"]["exe"].startswith("/dev/shm/.x/") and \
        P["shm-binary"]["cwd"] == "/dev/shm/.x"
    c["proc:listener"] = P["listener"]["row"]["user"] == "www-data" and \
        f"pid={P['listener']['row']['pid']}," in P["listener"]["ss"][0]
    c["proc:deleted-exe"] = P["deleted-exe"]["exe"].endswith("(deleted)") and \
        P["deleted-exe"]["exe_hash"] == P["deleted-exe"]["sleep_hash"]
    c["proc:deleted-open-file"] = "(deleted)" in P["deleted-open-file"]["fds"][0] and \
        "session opened" in P["deleted-open-file"]["recovered"]
    c["proc:orphan"] = P["orphan"]["row"]["ppid"] == 1
    c["proc:environ"] = P["environ"]["environ"] == ["HISTFILE=/dev/null", "HISTSIZE=0"]
    c["proc:preload"] = P["preload"]["maps"] == ["/dev/shm/.x/libsys.so"]
    c["proc:child-shell"] = P["child-shell"]["children"][0]["comm"] == "sh" and \
        P["child-shell"]["grandchildren"][0]["args"] == "sleep 900"
    c["proc:packet-socket"] = P["packet-socket"]["ss"][0].startswith("p_raw")
    c["proc:no-host-paths"] = "/home/" not in json.dumps(L["proc"])
    c["proc:comm-truncation"] = P["comm-truncation"]["row"]["comm"] == "systemd-journal" and \
        P["comm-truncation"]["exe"].endswith("/systemd-journald-helper")
    C = L["cron"]
    for cid, want in CRON_WANT.items():
        got = [x.replace("T", " ") for x in C[cid]["next"]]
        c[f"cron:{cid}"] = all(w in g for w, g in zip(want, got, strict=True))
    c["cron:sunday-0-equals-7"] = [x[:10] for x in C["sunday-7"]["next"]] == \
        [x[:10] for x in C["sunday-7"]["other"]]
    T = L["tz"]
    for cid, r in T.items():
        items = r["items"]
        if cid == "iso-offsets":
            c[f"tz:{cid}"] = all(x["gnu"] == x["utc"] for x in items)
        elif cid == "spring-gap":
            c[f"tz:{cid}"] = not items[0]["exists"] and "invalid date" in items[0]["gnu"]
        elif cid == "fall-ambiguous":
            c[f"tz:{cid}"] = items[0]["fold0"] != items[0]["fold1"] and \
                items[0]["gnu"] == items[0]["fold0"]
        else:
            c[f"tz:{cid}"] = all(x["gnu"] == x["utc"] and x["exists"] for x in items)
    c["tz:elapsed"] = T["elapsed-fall"]["elapsed"] == "2 h 20 min" and \
        T["elapsed-spring"]["elapsed"] == "20 minutes"
    c["tz:dst-mismatch"] = T["dst-mismatch"]["diff"] == 4
    W = L["wtmp"]
    c["wtmp:session"] = any("(01:27)" in x for x in W["session"]["last"])
    c["wtmp:crash"] = any("crash" in x for x in W["crash"]["last"]) and \
        sum("still running" in x for x in W["crash"]["last"]) == 2
    c["wtmp:gone"] = any("gone - no logout" in x for x in W["gone"]["last"])
    src = L["sources"]["util_linux_last_c"]["text_checks"]
    c["wtmp:is-phantom-rules"] = all(src.values())
    c["wtmp:fail-then-success"] = sum(x.split()[0] in ("admin", "oracle", "deploy")
                                      for x in W["fail-then-success"]["lastb"]) == 3
    c["wtmp:clean-shutdown"] = any(x.startswith("shutdown") for x in
                                   W["clean-shutdown"]["last"])
    c["wtmp:tz-display"] = "00:14:02" in W["tz-display"]["local_login"] and \
        "08:14:02" in W["tz-display"]["utc_login"]
    D = L["dkim"]
    dwant = {"valid": "pass", "body-edited": "fail", "subject-edited": "fail",
            "replyto-added": "pass", "relaxed-ws": "pass", "simple-ws": "fail",
            "length-tag": "pass", "no-key": "fail", "other-domain": "pass"}
    for cid, w in dwant.items():
        c[f"dkim:{cid}"] = D[cid]["result"] == w
    c["dkim:originals-verify"] = all(
        r["original"] == ("fail" if cid == "no-key" else "pass") for cid, r in D.items())
    c["dkim:body-hash-reason"] = "body hash" in (D["body-edited"]["reason"] or "")
    c["dkim:length-tag-present"] = bool(D["length-tag"]["l"])
    G = L["dpkg"]
    gwant: dict[str, list[str]] = {"binary-changed": ["??5??????   /usr/sbin/cron"],
             "conffile-changed": ["??5?????? c /etc/default/cron"],
             "missing": ["missing     /usr/sbin/cron"], "extra-file": [], "suid-added": [],
             "md5sums-rewritten": []}
    for cid, gw in gwant.items():
        c[f"dpkg:{cid}"] = G[cid]["output"] == gw and not G[cid]["stderr"]
    F = G["suid-added"]["find"]
    c["dpkg:suid-find-needs-no-mtime-filter"] = F["all"] == ["/usr/sbin/cron"] and \
        F["newer_status"] == [] and F["cnewer_status"] == ["/usr/sbin/cron"]
    c["proc:comm-is-mutable"] = L["comm_rename"]["comm"] == "sshd" and \
        "python3" in L["comm_rename"]["exe"]
    c["shell:env-sets-child-only"] = L["shell"]["output"] == [
        "child: /dev/null 0", "parent: /root/.bash_history 500"]
    return c


def version(cmd: list[str], pat: str) -> str:
    m = re.search(pat, (lambda p: p.stdout + p.stderr)(run(cmd)))
    return m.group(1) if m else "?"


def main() -> int:
    from importlib.metadata import version as pkgv
    L: dict[str, Any] = {"proc": proc(), "cron": cron(), "tz": tz(), "wtmp": wtmp(),
                         "dkim": dkim_cases(), "dpkg": dpkg(), "shell": shell_env_scope(),
                         "comm_rename": comm_rename(),
                         "sources": sources()}
    checks = checks_for(L)
    tools = {"kernel": version(["uname", "-r"], r"(\S+)"),
             "procps": version(["ps", "--version"], r"([\d.]+)"),
             "util-linux": version(["last", "--version"], r"util-linux ([\d.]+)"),
             "dpkg": version(["dpkg", "--version"], r"version ([\d.]+)"),
             "coreutils-date": version(["date", "--version"], r"\(GNU coreutils\) ([\d.]+)"),
             "croniter": pkgv("croniter"), "dkimpy": pkgv("dkimpy"),
             "tzdata-python": pkgv("tzdata") if _has("tzdata") else "system"}
    ledger = {"schema": "gemma-cyber/ir-ledger@1", "retrieved": dt.date.today().isoformat(),
              "tools": tools, "checks": checks, **L}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: {tools}; {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


def _has(mod: str) -> bool:
    from importlib.util import find_spec
    return find_spec(mod) is not None


if __name__ == "__main__":
    sys.exit(main())
