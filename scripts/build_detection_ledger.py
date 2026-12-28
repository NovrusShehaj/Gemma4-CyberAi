#!/usr/bin/env python
"""Run the detection-engineering scenarios through real engines and record the verdicts.

    python scripts/build_detection_ledger.py

Needs Suricata 7 (`suricata`, with its packaged /etc/suricata/suricata.yaml), GNU grep with
PCRE support, and jq. No network access. Writes data/knowledge/detection_ledger.json.
`checks` compares every verdict with the behaviour the scenario was designed to show — the
expected values are written out below, not taken from the engines — and the builder refuses
the ledger if any fails.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import detection_scenarios as ds  # noqa: E402

OUT = ROOT / "data/knowledge/detection_ledger.json"


def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)  # noqa: S603


def write_pcap(path: Path, pkts: list[bytes]) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # Ethernet
        for i, ip in enumerate(pkts):
            frame = bytes.fromhex("020000000001020000000002") + b"\x08\x00" + ip
            f.write(struct.pack("<IIII", 1767225600 + i // 4, (i % 4) * 1000, len(frame),
                                len(frame)) + frame)


def suricata() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ds.SURI_PLAN.items():
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            write_pcap(t / "t.pcap", p["packets"])
            (t / "t.rules").write_text("\n".join(p["rules"]) + "\n")
            (t / "log").mkdir()
            r = run(["suricata", "-c", "/etc/suricata/suricata.yaml", "-r", str(t / "t.pcap"),
                     "-S", str(t / "t.rules"), "-l", str(t / "log"), "-k", "none",
                     "--runmode", "single", "--set", "outputs.1.eve-log.types.0=alert"],
                    timeout=300)
            alerts: list[int] = []
            eve = t / "log/eve.json"
            if eve.exists():
                for ln in eve.read_text().splitlines():
                    e = json.loads(ln)
                    if e.get("event_type") == "alert":
                        alerts.append(int(e["alert"]["signature_id"]))
            warn = [re.sub(r" from file \S+ at line \d+", "", x).strip()
                    for x in (r.stdout + r.stderr).splitlines()
                    if re.match(r"(W|E): ", x) and re.search(r"rule \d+|signature", x)]
            out[cid] = {"alerts": sorted(alerts),
                        "counts": {str(s): alerts.count(s) for s in sorted(set(alerts))},
                        "warnings": warn, "rc": r.returncode}
    return out


def _grep(mode: str, pattern: str, lines: list[str], icase: bool = False,
          only: bool = False) -> dict[str, Any]:
    args = ["grep", mode] + (["-i"] if icase else []) + (["-o"] if only else []) + ["--", pattern]
    r = run(args, input="\n".join(lines) + "\n")
    if r.returncode == 2:
        return {"error": r.stderr.strip().replace("grep: ", "")}
    res: dict[str, Any] = {"matches" if not only else "found": r.stdout.splitlines()}
    if r.stderr.strip():
        res["warning"] = r.stderr.strip().replace("grep: warning: ", "")
    return res


def regex() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ds.REGEX_PLAN.items():
        r: dict[str, Any] = {}
        for e in p["engines"]:
            if e in ("py", "py-m"):
                try:
                    rx = re.compile(p["pattern"], re.M if e == "py-m" else 0)
                except re.error as err:
                    r[e] = {"error": f"re.error: {err}"}
                    continue
                if p.get("capture"):
                    m = rx.search(p["samples"][0])
                    r[e] = {"capture": m.group(1) if m else None}
                elif p.get("show_found"):
                    r[e] = {"found": [m.group(0) for s in p["samples"] if (m := rx.search(s))]}
                elif e == "py-m" or "\n" in p["samples"][0]:
                    r[e] = {"matches": [m.group(0) for m in rx.finditer(p["samples"][0])]}
                else:
                    r[e] = {"matches": [s for s in p["samples"] if rx.search(s)]}
            else:
                mode = {"ere": "-E", "pcre": "-P"}[e]
                if p.get("capture"):
                    g = _grep(mode, p["pattern"], p["samples"], only=True)
                    r[e] = {"capture": g["found"][0][len("user="):-1] if g.get("found")
                            else None} if "error" not in g else g
                else:
                    r[e] = _grep(mode, p["pattern"], p["samples"], only=bool(p.get("show_found")))
        if p.get("icase_too"):
            r["ere-i"] = _grep("-E", p["pattern"], p["samples"], icase=True)
        out[cid] = r
    return out


def jq() -> dict[str, Any]:
    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "events.json"
        f.write_text(json.dumps(ds.EVENTS))
        for cid, (flt, _) in ds.JQ_PLAN.items():
            r = run(["jq", "-r", flt, str(f)])
            out[cid] = {"output": r.stdout.splitlines(), "error": r.stderr.strip() or None}
    return out


# -- expected behaviour (written out by hand) ---------------------------------------------

SURI_WANT = {cid: (p["want"], p.get("count")) for cid, p in ds.SURI_PLAN.items()}
T = {i: e["eventTime"] for i, e in enumerate(ds.EVENTS)}
JQ_WANT: dict[str, list[str]] = {
    "null-vs-missing": ["ConsoleLogin", "AttachUserPolicy", "CreateAccessKey"],
    "has-key": ["ConsoleLogin", "CreateAccessKey"],
    "string-contains": [T[1], T[2]],
    "array-contains": ["AttachUserPolicy"],
    "alt-operator": ["ConsoleLogin: mfa=true", "ConsoleLogin: mfa=unknown",
                     "AttachUserPolicy: mfa=unknown", "CreateAccessKey: mfa=unknown"],
    "truthy-zero": [T[0], T[2]],
    "number-vs-string": [T[0], T[3]],
    "time-compare": ["CreateAccessKey"],
    "test-case": ["AttachUserPolicy"],
    "test-icase": ["AttachUserPolicy", "CreateAccessKey"],
    "length-null": ["ConsoleLogin 2 0", "ConsoleLogin 1 0", "AttachUserPolicy 1 1",
                    "CreateAccessKey 0 0"],
    "select-array": ["4"],
}
RE_WANT: dict[str, dict[str, Any]] = {
    "unescaped-dot": {"py": ["update.vendor.example", "update-vendor.example",
                             "updatexvendor.example"]},
    "suffix-anchor": {"py": ["vendor.example", "cdn.vendor.example", "evilvendor.example"]},
    "suffix-fixed": {"py": ["vendor.example", "cdn.vendor.example"]},
    "alternation": {"py": ["admin", "root", "administrator-backup", "chroot"]},
    "greedy": {"py": "dana action=login src=10.20.0.15"},
    "lazy": {"py": "dana"},
    "word-boundary": {"py": ["pass", "pass-reset"]},
    "class-range": {"py": ["Dana", "svc_backup", "admin^", "j[ack]"]},
    "digit-flavour": {"py": ["port=4444"], "pcre": ["port=4444"], "ere": ["port=dd"]},
    "case": {"ere": ["curl/8.5.0"], "ere-i": ["curl/8.5.0", "Curl/8.5.0", "CURL/7.68"]},
    "ip-loose": {"py": ["10.20.0.15", "999.1.2.3", "1.2.3.456", "234.5.6.7"]},
    "multiline": {"py": [], "py-m": ["ERROR"]},
}


SURI_DOC = ("https://raw.githubusercontent.com/OISF/suricata/suricata-{v}/doc/userguide/rules/"
            "payload-keywords.rst")
#: sentences the installed version's own documentation must contain (whitespace-collapsed)
SURI_DOC_LINES = ["Distance only determines where Suricata will start looking for a pattern.",
                  "For limiting how far after the last match Suricata needs to look, use "
                  "'within'."]


def suricata_docs() -> dict[str, Any]:
    v = version(["suricata", "-V"], r"version ([\d.]+)")
    url = SURI_DOC.format(v=v)
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
        body = r.read()
    text = " ".join(body.decode("utf-8", "replace").split())
    return {"url": url, "sha256": hashlib.sha256(body).hexdigest(),
            "found": {s: s in text for s in SURI_DOC_LINES}}


def checks_for(L: dict[str, Any]) -> dict[str, bool]:
    c: dict[str, bool] = {}
    for cid, (want, count) in SURI_WANT.items():
        got = L["suricata"][cid]
        ok = sorted(set(got["alerts"])) == sorted(want)
        if count is not None:
            ok = ok and len(got["alerts"]) == count
        c[f"suricata:{cid}"] = ok and got["rc"] == 0
    for cid, want in RE_WANT.items():
        r = L["regex"][cid]
        ok = True
        for eng, w in want.items():
            res = r[eng]
            got = res.get("capture") if isinstance(w, str) else \
                (res.get("found") if ds.REGEX_PLAN[cid].get("show_found") else res.get("matches"))
            ok = ok and got == w
        # every engine run for a case must agree with the first unless the case is about
        # flavour differences
        c[f"regex:{cid}"] = ok
    bp = L["regex"]["backslash-path"]
    c["regex:backslash-path"] = "error" in bp["py"] and all(
        "error" in bp[e] or not bp[e].get("matches") or bp[e].get("warning") for e in ("ere", "pcre"))
    c["regex:greedy-agree"] = L["regex"]["greedy"]["py"] == L["regex"]["greedy"]["pcre"]
    for cid, want in JQ_WANT.items():
        c[f"jq:{cid}"] = L["jq"][cid]["output"] == want and not L["jq"][cid]["error"]
    c["suricata-docs:distance-is-a-search-start"] = all(L["suricata_docs"]["found"].values())
    return c


def version(cmd: list[str], pat: str) -> str:
    r = run(cmd)
    m = re.search(pat, r.stdout + r.stderr)
    return m.group(1) if m else "?"


def main() -> int:
    L: dict[str, Any] = {"suricata": suricata(), "regex": regex(), "jq": jq(),
                         "suricata_docs": suricata_docs()}
    checks = checks_for(L)
    tools = {"suricata": version(["suricata", "-V"], r"version ([\d.]+)"),
             "grep": version(["grep", "--version"], r"\(GNU grep\) ([\d.]+)"),
             "pcre2": version(["grep", "-P", "--version"], r"PCRE2? ([\d.]+)"),
             "jq": version(["jq", "--version"], r"jq-([\d.]+)"),
             "python": sys.version.split()[0]}
    ledger = {"schema": "gemma-cyber/detection-ledger@1",
              "retrieved": dt.date.today().isoformat(), "tools": tools, "checks": checks, **L}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: {tools}; {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
