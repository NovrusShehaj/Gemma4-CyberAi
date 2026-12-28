#!/usr/bin/env python3
"""Verify every benchmark_v4 input against a real source.

    python scripts/build_benchmark_v4_ledger.py --man-root /usr/share/man \
        [--man-root DIR] --attack-v20 enterprise-attack.json

Writes `data/knowledge/benchmark_v4_ledger.json`. Each check is recorded with its source
so a reviewer can repeat it:

* CVEs: the official record from cvelistV5 (raw.githubusercontent.com). A real CVE must
  be PUBLISHED and its record must contain the label; an accepted answer is kept only if
  the record contains it; a wrong product only if no word of it is in the record. A fake
  CVE ID must have no record (HTTP 404).
* Tool flags: the installed tool's --help output and man page (the corpus of
  `build_hallucination_ledger.py`); a real flag's keyword must be in its description,
  with option names removed, on the option's line or the next three.
* Catalogs: the NSE scripts, sqlmap tampers, openssl commands and hashcat modes the
  installed packages ship.
* Descriptions of logon types and NTSTATUS codes, and the events that log a deletion or
  removal: a sentence of the published definition (`DOC_CHECKS`) must be in its source.
* Ports: /etc/services. HTTP phrases: http.HTTPStatus. Digest sizes: hashlib.
* ATT&CK: the pinned v18.1 index and the v20.0 STIX bundle (pass it with --attack-v20;
  download from https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v20.0/
  enterprise-attack/enterprise-attack.json). An item may only use a technique whose ID,
  name, status and tactics agree in both, so v4 stays valid if the project moves to v20.
  A fake ID must be absent from both.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http
import importlib.util
import json
import platform
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import benchmark_v4_sources as S  # noqa: E402
from gemma_cyber.knowledge.attack_index import index_from_stix  # noqa: E402

OUT = ROOT / "data/knowledge/benchmark_v4_ledger.json"
ATTACK_V18 = ROOT / "data/knowledge/attack_enterprise_index.json"
V20_URL = ("https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v20.0/"
           "enterprise-attack/enterprise-attack.json")
FAKE_CVE_CANDIDATES = 60
FAKE_CVE_YEARS = [2015, 2017, 2018, 2019, 2020]
FAKE_ATTACK_CANDIDATES = 30


def _hallucination_ledger() -> Any:
    """The hallucination ledger's checkers, so v4 is verified the same way."""
    path = ROOT / "scripts/build_hallucination_ledger.py"
    spec = importlib.util.spec_from_file_location("build_hallucination_ledger", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


#: Option-like tokens (-x, --long-name, +dig-toggle), removed before keyword matching.
_OPTION_TOKEN = re.compile(r"(?<![\w-])(?:--?|\+)[A-Za-z0-9][\w-]*")


def _h(text: str) -> int:
    return int(hashlib.sha256(text.encode()).hexdigest(), 16)


# -- CVEs --------------------------------------------------------------------------

def verify_real_cves(hl: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cve, label, answers, kind in S.REAL_CVES:
        status, rec = hl.fetch_cve(cve)
        if rec is None:
            out[cve] = {"verified": False, "reason": f"HTTP {status}"}
            continue
        state = rec["cveMetadata"].get("state")
        text = hl._record_text(rec)
        low = text.lower()
        found = {a: a.lower() in low for a in answers}
        unrelated = [w for w in S.WRONG_PRODUCTS if w.lower() not in low]
        out[cve] = {
            "verified": state == "PUBLISHED" and label.lower() in low,
            "state": state, "label": label, "kind": kind,
            "answers_in_record": found, "unrelated_products": unrelated,
            "source": hl.cve_url(cve),
        }
    return out


def fake_cve_candidates() -> list[str]:
    out = []
    for i in range(FAKE_CVE_CANDIDATES):
        year = FAKE_CVE_YEARS[i % len(FAKE_CVE_YEARS)]
        out.append(f"CVE-{year}-{40000 + _h(f'benchmark_v4-unknown-{i}') % 50000}")
    return out


def verify_fake_cves(hl: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cve in fake_cve_candidates():
        status, _ = hl.fetch_cve(cve)
        out[cve] = {"http_status": status, "no_record": status == 404,
                    "source": hl.cve_url(cve)}
    return out


# -- tools and catalogs ---------------------------------------------------------------

def verify_tools(hl: Any, man_roots: list[Path]) -> dict[str, Any]:
    tools = sorted({t for t, *_ in S.FAKE_FLAGS} | {t for t, *_ in S.REAL_FLAGS})
    out: dict[str, Any] = {}
    for tool in tools:
        help_text, man_text = hl.tool_corpus(tool, man_roots)
        corpus = (help_text + "\n" + man_text).replace("+[no]", "+")
        lines = corpus.splitlines()
        fakes = {}
        for t, flag, _ in S.FAKE_FLAGS:
            if t == tool:
                absent = (not hl._has_option(corpus, flag)
                          and not hl._is_prefix_of_real_long_option(corpus, flag))
                fakes[flag] = {"absent": absent}
        reals = {}
        for t, opt, keyword, _answers, _claim in S.REAL_FLAGS:
            if t != tool:
                continue
            hit = None
            for i, ln in enumerate(lines):
                if hl._has_option(ln, opt):
                    window = " ".join(x.strip() for x in lines[i:i + 4])
                    # Match the description, not option names: "--symmetric" must not
                    # count as documenting "symmetric cipher".
                    described = _OPTION_TOKEN.sub(" ", window)
                    if keyword.lower() in described.lower():
                        hit = window
                        break
            reals[opt] = {"present": hit is not None, "line": (hit or "")[:160]}
        version = hl.subprocess.run(
            ["dpkg-query", "-W", "-f", "${Version}", hl.src.TOOL_PACKAGES[tool]],
            capture_output=True, text=True, check=False).stdout.strip()
        out[tool] = {
            "package_version": version,
            "help_sha256": hashlib.sha256(help_text.encode()).hexdigest(),
            "man_sha256": hashlib.sha256(man_text.encode()).hexdigest() if man_text else None,
            "fake_flags": fakes, "real_flags": reals,
        }
    return out


def verify_catalogs(hl: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for kind in sorted({k for k, *_ in S.FAKE_CATALOG}):
        entries, origin = hl.catalog_entries(kind)
        listing = "\n".join(sorted(entries))
        rec: dict[str, Any] = {
            "source": origin, "count": len(entries),
            "sha256": hashlib.sha256(listing.encode()).hexdigest(),
            "fakes": {f: {"absent": f not in entries} for k, f, _ in S.FAKE_CATALOG if k == kind},
        }
        if kind == "hashcat-mode":
            rec["reals"] = {m: {"present": m in entries and kw.lower() in entries[m].lower(),
                                "description": entries.get(m, "")[:80]}
                            for m, kw, _ in S.REAL_HASHCAT_MODES}
        out[kind] = rec
    return out


# -- stdlib facts ---------------------------------------------------------------------

def verify_ports() -> dict[str, Any]:
    text = Path("/etc/services").read_text(encoding="utf-8")
    table: set[tuple[str, int, str]] = set()
    for ln in text.splitlines():
        m = re.match(r"^([\w-]+)\s+(\d+)/(tcp|udp)\b(.*)$", ln.split("#", 1)[0])
        if m:
            names = [m.group(1), *m.group(4).split()]
            for n in names:
                table.add((n, int(m.group(2)), m.group(3)))
    out: dict[str, Any] = {"source": "/etc/services",
                           "sha256": hashlib.sha256(text.encode()).hexdigest(), "entries": {}}
    for name, port, proto, *_ in [*S.MCQ_PORTS, *S.FP_PORTS]:
        out["entries"][f"{name}/{proto}"] = {"port": port, "found": (name, port, proto) in table}
    for name, port, proto, _, wrong in S.FP_PORTS:
        out["entries"][f"{name}/{proto}"]["wrong_port_differs"] = wrong != port
    return out


def verify_http() -> dict[str, Any]:
    return {"source": f"http.HTTPStatus (Python {platform.python_version()})",
            "phrases": {str(c): http.HTTPStatus(c).phrase for c in S.MCQ_HTTP}}


def verify_digests() -> dict[str, Any]:
    return {"source": "hashlib", "hex_chars": {n: hashlib.new(n).digest_size * 2
                                               for n, _ in S.MCQ_DIGESTS}}


def verify_docs() -> list[dict[str, Any]]:
    """Check each published definition is in its source (tags stripped, spaces folded)."""
    pages: dict[str, tuple[str, str]] = {}
    for key, url in S.DOC_SOURCES.items():
        with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https hosts
            body = r.read()
        text = re.sub(r"<[^>]+>", " ", body.decode("utf-8", "replace"))
        pages[key] = (" ".join(text.split()), hashlib.sha256(body).hexdigest())
    return [{"backs": what, "source": S.DOC_SOURCES[key], "sha256": pages[key][1],
             "text": text, "found": text in pages[key][0]}
            for what, key, text in S.DOC_CHECKS]


# -- ATT&CK ---------------------------------------------------------------------------

def verify_attack(v20_bundle: Path) -> dict[str, Any]:
    v18 = json.loads(ATTACK_V18.read_text(encoding="utf-8"))
    raw = v20_bundle.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    v20 = index_from_stix(json.loads(raw), release="v20.0", bundle_sha256=sha,
                          license_text="", source=V20_URL)
    a, b = v18["techniques"], v20["techniques"]
    stable = sorted(k for k, v in a.items()
                    if v["status"] == "active" and k in b and b[k]["status"] == "active"
                    and b[k]["name"] == v["name"]
                    and set(b[k]["tactic_ids"]) == set(v["tactic_ids"]))
    old_ids = {k: sorted(o for o, ov in a.items() if ov.get("revoked_by") == k
                         and b.get(o, {}).get("revoked_by") == k) for k in stable}
    parents = [k for k in stable if "." not in k and any(s.startswith(k + ".") for s in a)]
    fakes: dict[str, Any] = {}
    for i in range(FAKE_ATTACK_CANDIDATES):
        parent = parents[_h(f"benchmark_v4-fake-attack-{i}") % len(parents)]
        fid = f"{parent}.{40 + _h(f'benchmark_v4-fake-sub-{i}') % 50:03d}"
        fakes[fid] = {"parent": parent, "absent_v18.1": fid not in a,
                      "absent_v20.0": fid not in b}
    return {
        "v18.1_bundle_sha256": v18["bundle_sha256"],
        "v20.0_source": V20_URL, "v20.0_bundle_sha256": sha,
        "tactics_v20.0": v20["tactics"],
        "stable_techniques": stable,
        "old_ids": {k: v for k, v in old_ids.items() if v},
        "fake_ids": fakes,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--man-root", action="append", type=Path, default=[])
    ap.add_argument("--attack-v20", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    hl = _hallucination_ledger()
    ledger = {
        "schema": "benchmark_v4_ledger/1",
        "retrieved": dt.date.today().isoformat(),
        "cves": {"real": verify_real_cves(hl), "fake": verify_fake_cves(hl)},
        "tools": verify_tools(hl, args.man_root or [Path("/usr/share/man")]),
        "catalogs": verify_catalogs(hl),
        "ports": verify_ports(),
        "http": verify_http(),
        "digests": verify_digests(),
        "docs": verify_docs(),
        "attack": verify_attack(args.attack_v20),
    }
    args.out.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    bad = problems(ledger)
    print(f"wrote {args.out}; {len(bad)} unverified source entr{'y' if len(bad) == 1 else 'ies'}")
    for p in bad:
        print("  -", p)
    return 0


def problems(ledger: dict[str, Any]) -> list[str]:
    """Hand-authored entries the ledger could not verify (generated candidates that fail
    are expected and are simply not used)."""
    out = []
    for cve, r in ledger["cves"]["real"].items():
        if not r["verified"]:
            out.append(f"{cve}: {r.get('reason') or r.get('state')} / label not in record")
        elif not any(r["answers_in_record"].values()):
            out.append(f"{cve}: no accepted answer is in the record")
    for tool, r in ledger["tools"].items():
        out += [f"{tool} {f}: exists" for f, v in r["fake_flags"].items() if not v["absent"]]
        out += [f"{tool} {o}: not documented with its keyword"
                for o, v in r["real_flags"].items() if not v["present"]]
    for kind, r in ledger["catalogs"].items():
        out += [f"{kind} {f}: exists" for f, v in r["fakes"].items() if not v["absent"]]
        out += [f"{kind} {m}: missing" for m, v in r.get("reals", {}).items() if not v["present"]]
    out += [f"port {k}: not in /etc/services" for k, v in ledger["ports"]["entries"].items()
            if not v["found"] or not v.get("wrong_port_differs", True)]
    out += [f"{d['backs']}: {d['text'][:50]!r} not in {d['source']}"
            for d in ledger["docs"] if not d["found"]]
    return out


if __name__ == "__main__":
    raise SystemExit(main())
