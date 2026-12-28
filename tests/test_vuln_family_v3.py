"""The sft_v0.3 vulnerability-analysis family: tool verdicts re-derived independently.

The tests carry their own Debian version comparison (Policy 5.6.12), a small PEP 440 model,
npm caret/tilde expansion, the CVSS v3.1 base-score formula (with the specification's
Roundup), a readelf interpreter for the hardening properties, and an sshd_config model
(first value wins, Include in place, Match until the next Match). Each must agree with both
the answer and what the real tool reported.
"""

from __future__ import annotations

import ipaddress
import math
import re

import pytest

from gemma_cyber.data import vuln_scenarios as vs
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return vs.load_vuln_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[vs.VulnCase]:
    return vs.generate(ledger)


def _case(cases: list[vs.VulnCase], cid: str) -> vs.VulnCase:
    return next(c for c in cases if c.id == cid)


# -- version schemes -------------------------------------------------------------------

def _order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _verrevcmp(a: str, b: str) -> int:
    while a or b:
        na = re.match(r"\D*", a).group(0)  # type: ignore[union-attr]
        nb = re.match(r"\D*", b).group(0)  # type: ignore[union-attr]
        for i in range(max(len(na), len(nb))):
            ca = _order(na[i]) if i < len(na) else 0
            cb = _order(nb[i]) if i < len(nb) else 0
            if ca != cb:
                return -1 if ca < cb else 1
        a, b = a[len(na):], b[len(nb):]
        da = re.match(r"\d*", a).group(0)  # type: ignore[union-attr]
        db = re.match(r"\d*", b).group(0)  # type: ignore[union-attr]
        if int(da or 0) != int(db or 0):
            return -1 if int(da or 0) < int(db or 0) else 1
        a, b = a[len(da):], b[len(db):]
    return 0


def _dpkg_cmp(x: str, y: str) -> int:
    def split(v: str) -> tuple[int, str, str]:
        ep, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(ep or 0), up, rev
    ex, ux, rx = split(x)
    ey, uy, ry = split(y)
    if ex != ey:
        return -1 if ex < ey else 1
    return _verrevcmp(ux, uy) or _verrevcmp(rx, ry)


def _pep440_key(v: str) -> tuple:
    m = re.fullmatch(r"(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?", v)
    assert m, v
    rel = tuple(int(x) for x in m.group(1).split("."))
    pre = ({"a": 0, "b": 1, "rc": 2}[m.group(2)], int(m.group(3))) if m.group(2) else (9, 0)
    return rel + (0,) * (4 - len(rel)), pre


def _pep440_in(v: str, spec: str) -> bool:
    for s in spec.split(","):
        op, ver = re.match(r"(>=|<=|!=|==|<|>)(.+)", s).groups()  # type: ignore[union-attr]
        if ver.endswith(".*"):
            pref = tuple(int(x) for x in ver[:-2].split("."))
            match = _pep440_key(v)[0][:len(pref)] == pref
            if (op == "!=") == match:
                return False
            continue
        a, b = _pep440_key(v), _pep440_key(ver)
        if not {">=": a >= b, "<": a < b, "<=": a <= b, ">": a > b, "==": a == b,
                "!=": a != b}[op]:
            return False
    return True


def _npm_upper(rng: str) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    op, v = rng[0], tuple(int(x) for x in rng[1:].split("."))
    lo = (v[0], v[1], v[2])
    if op == "~":
        return lo, (v[0], v[1] + 1, 0)
    if v[0] > 0:
        return lo, (v[0] + 1, 0, 0)
    return lo, (0, v[1] + 1, 0)  # ^0.y.z: patch updates only


def test_versions(cases: list[vs.VulnCase], ledger: dict) -> None:
    for cid, p in vs.VERSION_PLAN.items():
        r = ledger["versions"][cid]
        a = _case(cases, f"v3-vuln-ver-{cid}").answer
        if p["scheme"] == "dpkg":
            fixed = _dpkg_cmp(p["installed"], p.get("fixed_epoch", p["fixed"])) >= 0
            assert r["fixed"] == fixed, cid
            assert a.startswith("**Fixed.**" if fixed else "**Not fixed.**"), cid
            if "fixed_epoch" in p:
                assert r["literal"] == (_dpkg_cmp(p["installed"], p["fixed"]) >= 0)
        elif p["scheme"] == "pep440":
            inside = _pep440_in(p["installed"], p["spec"])
            assert r["in"] == inside, cid
            assert a.startswith("**Affected.**" if inside else "**Not affected.**"), cid
        elif "available" in p:
            lo, hi = _npm_upper(p["range"])
            ok = [v for v in p["available"] if lo <= tuple(int(x) for x in v.split(".")) < hi]
            best = max(ok, key=lambda v: tuple(int(x) for x in v.split(".")))
            reach = tuple(int(x) for x in best.split(".")) >= \
                tuple(int(x) for x in p["fixed"].split("."))
            assert r == {"max_satisfying": best, "fix_reachable": reach}, cid
            assert a.startswith("**Yes.**" if reach else "**No.**"), cid
        else:  # pre-release vs a range with no pre-release comparators: excluded by default
            assert r == {"default": False, "include_prerelease": True}
            assert a.startswith("**Not affected — wrongly.**")
    assert _dpkg_cmp("1.0~rc1", "1.0") < 0 and _dpkg_cmp("1.10", "1.9") > 0


# -- CVSS v3.1 -------------------------------------------------------------------------

W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
     "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def _cvss(vector: str) -> tuple[float, float, float]:
    m = dict(x.split(":") for x in vector.split("/")[1:])
    changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0, impact, expl
    base = _roundup(min(1.08 * (impact + expl), 10)) if changed else \
        _roundup(min(impact + expl, 10))
    return base, impact, expl


def _sev(s: float) -> str:
    return "None" if s == 0 else "Low" if s < 4 else "Medium" if s < 7 else "High" if s < 9 \
        else "Critical"


def test_cvss(cases: list[vs.VulnCase], ledger: dict) -> None:
    for cid, p in vs.CVSS_PLAN.items():
        a = _case(cases, f"v3-vuln-cvss-{cid}").answer
        for v, rec in zip(p["vectors"], ledger["cvss"][cid], strict=True):
            base, impact, expl = _cvss(v)
            assert rec["score"] == base, (v, base, rec["score"])
            assert abs(rec["impact"] - impact) < 1e-3 and abs(rec["exploitability"] - expl) < 1e-3
            assert f"**{base} ({_sev(base)})**" in a, (cid, v)
    assert _roundup(4.02) == 4.1 and _roundup(4.0) == 4.0 and _roundup(4.000001) == 4.0


# -- binary hardening (from the recorded readelf lines) --------------------------------

def _props(rec: dict) -> dict:
    stack = next(x for x in rec["phdrs"] if x.startswith("GNU_STACK")).split()[-2]
    relro = any(x.startswith("GNU_RELRO") for x in rec["phdrs"])
    now = any(re.search(r"\bBIND_NOW\b|\bNOW\b", x) for x in rec["flags_dyn"])
    return {"pie": rec["type"].split()[1] == "DYN", "nx": "E" not in stack,
            "relro": "full" if relro and now else "partial" if relro else "none",
            "canary": "__stack_chk_fail" in rec["chk"],
            "fortify": any(s.endswith("_chk") for s in rec["chk"])}


def test_hardening(cases: list[vs.VulnCase], ledger: dict) -> None:
    for cid, p in vs.ELF_PLAN.items():
        rec = ledger["elf"][cid]["main"]
        props = _props(rec)
        for k, v in props.items():
            assert rec[k] == v, (cid, k)
        flags = " ".join(p["flags"])
        assert props["pie"] == ("-no-pie" not in flags)
        assert props["nx"] == ("execstack" not in flags)
        if "norelro" in flags:
            assert props["relro"] == "none"
        if "lazy" in flags:
            assert props["relro"] == "partial"
        a = _case(cases, f"v3-vuln-elf-{cid}").answer
        assert f"RELRO: **{props['relro']}**" in a
        assert f"stack canary: **{'yes' if props['canary'] else 'no'}**" in a
    assert not _props(ledger["elf"]["fortify-opt"]["main"])["fortify"]
    assert _props(ledger["elf"]["fortify-opt"]["compare"])["fortify"]
    assert "[" not in vs.PROG_PLAIN and "[64]" in vs.PROG_BUF  # no buffer -> no canary needed


# -- sshd_config model -----------------------------------------------------------------

def _sshd(main: str, dropins: dict[str, str], addr: str | None) -> dict[str, str | None]:
    lines: list[str] = []
    for ln in main.splitlines():
        if ln.startswith("Include "):
            for _, body in sorted(dropins.items()):
                lines += body.splitlines()
        else:
            lines.append(ln)
    eff: dict[str, str] = {}
    in_match, applies = False, True
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        key, val = s.split(None, 1)
        if key == "Match":
            in_match = True
            net = val.split()[1]
            applies = addr is not None and ipaddress.ip_address(addr) in ipaddress.ip_network(net)
            continue
        k = key.lower()
        if in_match:
            if applies:
                eff[f"match:{k}"] = eff.get(f"match:{k}", val)
        elif k not in eff:
            eff[k] = val
    out = {}
    for k in ("passwordauthentication", "permitrootlogin"):
        v = eff.get(f"match:{k}", eff.get(k))
        out[k] = "without-password" if v == "prohibit-password" else v
    return out


def test_sshd(cases: list[vs.VulnCase], ledger: dict) -> None:
    for cid, p in vs.SSHD_PLAN.items():
        a = _case(cases, f"v3-vuln-sshd-{cid}").answer
        for ctx in p["contexts"]:
            want = _sshd(p["main"], p.get("dropins", {}), ctx)
            got = ledger["sshd"][cid][str(ctx)]
            for k in p["keys"]:
                assert got[k] == want[k], (cid, ctx, k, got[k], want[k])
                assert f"`{k} {want[k]}`" in a, (cid, k)


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[vs.VulnCase]) -> None:
    banned = [r"prioriti", r"patch first", r"\bkev\b", r"known exploited", r"compensating",
              r"tls ?1\.0", r"backport", r"banner", r"false positive", r"zero-day", r"0-day",
              r"sql", r"injection", r"cross-site", r"\bxss\b", r"ssrf", r"\bidor\b", r"xxe",
              r"buffer overflow", r"return address", r"overwrit", r"shellcode", r"\brop\b",
              r"strcpy", r"\bupload"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-vuln-")]
    assert len(excluded) == 3 and not ids & set(excluded)
    assert "train-vuln-responsible-disclosure" in ids
    fam = build_report(result)["mixture"]["vulnerability_analysis"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_cvss_explanations_agree_with_the_computed_bands(cases: list[vs.VulnCase]) -> None:
    """Every "score (band)" an explanation names must be one the ledger computed."""
    for c in (x for x in cases if x.kind == "cvss"):
        computed = {(str(x["score"]), x["severity"]) for x in c.facts["scores"]}
        bands = {s for _, s in computed}
        prose = c.answer.split("\n\n", 1)[1]
        for score, band in re.findall(r"(\d+\.\d) \((None|Low|Medium|High|Critical)\)", prose):
            assert (score, band) in computed, (c.id, score, band)
        if re.search(r"both stay", prose):
            assert len(bands) == 1, c.id
    ui = _case(cases, "v3-vuln-cvss-user-interaction").answer
    assert "from 7.2 (High) to 6.1 (Medium)" in ui and "down a severity band" in ui
