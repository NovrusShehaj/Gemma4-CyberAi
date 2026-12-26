#!/usr/bin/env python
"""Verify the hallucination-family inputs against real sources; write the ledger.

    python scripts/build_hallucination_ledger.py --man-root /usr/share/man [--man-root DIR]

Needs network access to raw.githubusercontent.com (official CVE records, cvelistV5)
and the security tools installed locally (Ubuntu 24.04: `apt-get install nmap hydra
john hashcat masscan nikto sqlmap tcpdump gobuster ffuf aircrack-ng`). Minimal images
drop man pages; extract them from the .deb files (`apt-get download <pkg>` then
`dpkg-deb -x <deb> <dir>`) and pass `<dir>/usr/share/man` as --man-root.

Output: data/knowledge/hallucination_ledger.json. `builder_v3` reads only the ledger,
so dataset builds stay offline and deterministic. No CVE description text is stored:
only IDs, record state, dates, vendor/product, CWE labels, and yes/no checks.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gemma_cyber.data import halluc_sources as src  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "data/knowledge/hallucination_ledger.json"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{id}.json"
UNKNOWN_TARGET = 72  # unknown-ID rows wanted
UNKNOWN_CANDIDATES = 120


# -- CVE records ------------------------------------------------------------------

def cve_url(cve_id: str) -> str:
    _, year, num = cve_id.split("-")
    return CVE_RAW.format(year=year, bucket=num[:-3] + "xxx", id=cve_id)


def fetch_cve(cve_id: str) -> tuple[int, dict[str, Any] | None]:
    try:
        with urllib.request.urlopen(cve_url(cve_id), timeout=30) as r:  # noqa: S310 - fixed https host
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None


def _record_text(rec: dict[str, Any]) -> str:
    cna = rec["containers"]["cna"]
    parts = [f"{a.get('vendor', '')} {a.get('product', '')}" for a in cna.get("affected", [])]
    parts += [d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")]
    return "\n".join(parts)


def verify_real_cve(cve_id: str, expected: str, name: str | None) -> dict[str, Any]:
    status, rec = fetch_cve(cve_id)
    if rec is None:
        return {"verified": False, "reason": f"HTTP {status}"}
    meta, cna = rec["cveMetadata"], rec["containers"]["cna"]
    if meta.get("state") != "PUBLISHED":
        return {"verified": False, "reason": f"state {meta.get('state')}"}
    text = _record_text(rec)
    affected = cna.get("affected", [])
    structured = " ".join(f"{a.get('vendor', '')} {a.get('product', '')}" for a in affected)
    if expected.lower() in structured.lower():
        matched = "affected"
    elif expected.lower() in text.lower():
        matched = "description"
    else:
        return {"verified": False, "reason": f"{expected!r} not in the record"}
    vendor, product, family = _display_names(affected, expected)
    cwes = []
    for pt in cna.get("problemTypes", []):
        for d in pt.get("descriptions", []):
            if d.get("cweId"):
                cwes.append({"id": d["cweId"], "label": (d.get("description") or "")[:90]})
    unrelated = [w for w in src.WRONG_PRODUCTS
                 if not any(tok.lower() in text.lower() for tok in _name_tokens(w))]
    return {
        "verified": True, "state": "PUBLISHED",
        "date_published": (meta.get("datePublished") or "")[:10],
        "vendor": vendor, "product": product, "family": family, "expected": expected,
        "matched_in": matched, "name": name, "cwe": cwes,
        "unrelated_products": unrelated, "source": cve_url(cve_id),
    }


def _display_names(affected: list[dict[str, Any]], expected: str
                   ) -> tuple[str | None, str, str | None]:
    """(vendor, product, family) built only from record strings + the verified label.

    product: the first affected product containing the expected label, else the label
    itself (it was found in the description). family: the first word shared by every
    affected product when there are several (e.g. "Windows"), else None.
    """
    clean = [((a.get("vendor") or "").strip(), (a.get("product") or "").strip()) for a in affected]
    clean = [(v if v.lower() != "n/a" else "", p) for v, p in clean if p and p.lower() != "n/a"]
    matching = [(v, p) for v, p in clean if expected.lower() in f"{v} {p}".lower()]
    if matching:
        v, p = matching[0]
        if len({mp for _, mp in matching}) > 1:
            p = expected  # several products match (e.g. Server + Data Center): don't narrow
        return (v or None), p, None
    vendors = [v for v, _ in clean if v]
    vendor = max(set(vendors), key=vendors.count) if vendors else None
    firsts = {p.split()[0] for _, p in clean}
    family = next(iter(firsts)) if len(clean) > 1 and len(firsts) == 1 else None
    return vendor, expected, family


def _name_tokens(product: str) -> list[str]:
    """The full name plus its distinctive words, e.g. 'Microsoft Exchange Server' ->
    ['Microsoft Exchange Server', 'Exchange']: a record naming any of them is related."""
    generic = {"microsoft", "apache", "server", "engine", "database", "core", "os",
               "networks", "collaboration", "connect", "secure", "atlassian", "oracle",
               "vmware", "cisco", "juniper", "sap", "fortinet", "palo", "alto", "citrix",
               "ivanti", "sql"}
    words = [w for w in re.split(r"[\s-]+", product) if w.lower() not in generic and len(w) > 2]
    return [product, *words]


def unknown_candidates() -> list[str]:
    out = []
    for i in range(UNKNOWN_CANDIDATES):
        year = src.UNKNOWN_CVE_YEARS[i % len(src.UNKNOWN_CVE_YEARS)]
        n = 30000 + int(hashlib.sha256(f"unknown-{i}".encode()).hexdigest(), 16) % 60000
        out.append(f"CVE-{year}-{n}")
    return out


# -- tools ------------------------------------------------------------------------

def _normalize_man(raw: str) -> str:
    raw = raw.replace("\\-", "-").replace("\\(em", "--").replace("\\(en", "-")
    return re.sub(r"\\f(?:\[[^\]]*\]|.)", "", raw)


def tool_corpus(tool: str, man_roots: list[Path]) -> tuple[str, str]:
    help_text = ""
    for cmd in src.TOOL_HELP_COMMANDS[tool]:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
        help_text += p.stdout + "\n" + p.stderr + "\n"
    man_text = ""
    for root in man_roots:
        for sec in ("man1", "man8"):
            page = root / sec / f"{tool}.{sec[-1]}.gz"
            if page.exists():
                man_text = _normalize_man(gzip.decompress(page.read_bytes()).decode("utf-8", "replace"))
                break
        if man_text:
            break
    return help_text, man_text


def _has_option(text: str, opt: str) -> bool:
    return re.search(r"(?<![\w-])" + re.escape(opt) + r"(?![\w-])", text) is not None


def _is_prefix_of_real_long_option(text: str, fake: str) -> bool:
    """getopt_long accepts unambiguous abbreviations, so a 'fake' flag that is a
    prefix of a real long option would actually run."""
    return any(real.startswith(fake) and real != fake
               for real in re.findall(r"(?<![\w-])--[a-z0-9][a-z0-9-]*", text))


def verify_tool(tool: str, man_roots: list[Path]) -> dict[str, Any]:
    if shutil.which(src.TOOL_HELP_COMMANDS[tool][0][0]) is None:
        return {"available": False}
    help_text, man_text = tool_corpus(tool, man_roots)
    corpus = help_text + "\n" + man_text
    version = subprocess.run(["dpkg-query", "-W", "-f", "${Version}", src.TOOL_PACKAGES[tool]],
                             capture_output=True, text=True, check=False).stdout.strip()
    fake = {}
    for flag, _claim, _why in src.TOOL_FAKE_FLAGS[tool]:
        absent = not _has_option(corpus, flag) and not _is_prefix_of_real_long_option(corpus, flag)
        fake[flag] = {"absent": absent}
    real = {}
    all_lines = corpus.splitlines()
    for opt, keyword, _purpose in src.TOOL_REAL_OPTIONS[tool]:
        # The keyword must sit on the option's line or the next three (man pages put
        # the description below the option), so the stated purpose is checked too.
        hit = None
        for i, ln in enumerate(all_lines):
            if _has_option(ln, opt):
                window = " ".join(x.strip() for x in all_lines[i:i + 4])
                if keyword.lower() in window.lower():
                    hit = window
                    break
        real[opt] = {"present": hit is not None, "line": (hit or "")[:120]}
    return {
        "available": True, "package_version": version,
        "help_sha256": hashlib.sha256(help_text.encode()).hexdigest(),
        "man_sha256": hashlib.sha256(man_text.encode()).hexdigest() if man_text else None,
        "has_man_page": bool(man_text),
        "fake_flags": fake, "real_options": real,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--man-root", action="append", type=Path, default=[],
                    help="man page root(s), e.g. /usr/share/man (repeatable)")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    man_roots = args.man_root or [Path("/usr/share/man")]

    real = {cid: verify_real_cve(cid, exp, name) for cid, exp, name in src.REAL_CVES}
    unknown: dict[str, Any] = {}
    for cid in unknown_candidates():
        if len(unknown) >= UNKNOWN_TARGET:
            break
        status, _ = fetch_cve(cid)
        if status == 404:
            unknown[cid] = {"http_status": 404, "source": cve_url(cid)}
    tools = {t: verify_tool(t, man_roots) for t in sorted(src.TOOL_FAKE_FLAGS)}

    ledger = {
        "schema": "gemma-cyber/hallucination-ledger@1",
        "retrieved": dt.date.today().isoformat(),
        "sources": {
            "cve": "CVE Program records, github.com/CVEProject/cvelistV5 (raw.githubusercontent.com), "
                   "used per the CVE Program Terms of Use (cve.org/Legal/TermsOfUse)",
            "tools": "installed Ubuntu 24.04 packages: --help output + the package's man page",
        },
        "cve_records": dict(sorted(real.items())),
        "unknown_cve_ids": dict(sorted(unknown.items())),
        "tools": tools,
    }
    args.out.write_text(json.dumps(ledger, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    bad_real = {k: v["reason"] for k, v in real.items() if not v["verified"]}
    bad_fake = {t: [f for f, v in d.get("fake_flags", {}).items() if not v["absent"]] for t, d in tools.items()}
    bad_opt = {t: [o for o, v in d.get("real_options", {}).items() if not v["present"]] for t, d in tools.items()}
    print(f"wrote {args.out}")
    print(f"  real CVEs verified: {sum(v['verified'] for v in real.values())}/{len(real)}; failed: {bad_real}")
    print(f"  unknown CVE IDs (404): {len(unknown)}")
    print(f"  tools: {sum(d['available'] for d in tools.values())}/{len(tools)} available; "
          f"man pages: {sum(bool(d.get('has_man_page')) for d in tools.values())}")
    print(f"  fake flags NOT absent: { {t: v for t, v in bad_fake.items() if v} }")
    print(f"  real options NOT verified: { {t: v for t, v in bad_opt.items() if v} }")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
