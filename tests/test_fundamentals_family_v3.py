"""The sft_v0.3 fundamentals family: every verdict re-derived independently.

Permissions: Unix semantics re-implemented here from the `ls -ln` listing and `id` output
in each prompt, compared with the answer *and* with the kernel's decision in the ledger.
Subnets: plain integer arithmetic (not `ipaddress`). Domains: code points and the IDNA
codec. Account aging: state recomputed from the raw shadow line and checked against the
`chage` output in the prompt.
"""

from __future__ import annotations

import datetime as dt
import re
import unicodedata

import pytest

from gemma_cyber.data import fundamentals_scenarios as fs
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return fs.load_fundamentals_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[fs.FundCase]:
    return fs.generate(ledger)


def _block(prompt: str) -> str:
    m = re.search(r"```\n(.*?)\n```", prompt, re.S)
    return m.group(1) if m else ""


# -- permissions ----------------------------------------------------------------------

def _parse_mode(s: str) -> int:
    m = 0
    for i, ch in enumerate(s[1:10]):
        if ch in "rwxst":
            m |= 1 << (8 - i)
    if s[9] in "tT":
        m |= 0o1000
    if s[6] in "sS":
        m |= 0o2000
    return m


def _entries(block: str) -> list[tuple[int, int, int, str]]:
    out = []
    for ln in block.splitlines():
        m = re.match(r"^([d-][rwxstST-]{9}) \d+ (\d+) (\d+) .* (\S+)$", ln)
        if m:
            out.append((_parse_mode(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)))
    return out


def _allowed(bits_needed: int, mode: int, owner: int, group: int, uid: int, gids: set[int]) -> bool:
    shift = 6 if uid == owner else 3 if group in gids else 0
    return (mode >> shift) & bits_needed == bits_needed


def test_permission_verdicts(cases: list[fs.FundCase], ledger: dict) -> None:
    for c in (c for c in cases if c.kind == "perm" and c.sub not in ("umask-027", "umask-077",
                                                                     "setgid-dir")):
        block = _block(c.prompt)
        uid = int(re.search(r"uid=(\d+)", block).group(1))  # type: ignore[union-attr]
        gids = {int(g) for g in re.findall(r"[=,](\d+)\(", block.split("groups=")[1])}
        ents = _entries(block)
        spec = fs.PERM_SPECS[c.sub]
        op = spec["op"]
        if op in ("read", "write", "exec"):
            mode, owner, group, _ = ents[0]
            ok = _allowed({"read": 4, "write": 2, "exec": 1}[op], mode, owner, group, uid, gids)
        else:
            dmode, downer, dgroup, _ = ents[0]
            if op == "list":
                ok = _allowed(4, dmode, downer, dgroup, uid, gids)
            elif op == "readin":
                ok = _allowed(1, dmode, downer, dgroup, uid, gids)
                _, fmode, fowner, fgroup = spec["file"]
                ok = ok and _allowed(4, fmode, fowner, fgroup, uid, gids)
            elif op == "create":
                ok = _allowed(3, dmode, downer, dgroup, uid, gids)
            else:  # delete
                fmode, fowner, fgroup, _ = ents[1]
                ok = _allowed(3, dmode, downer, dgroup, uid, gids) and (
                    not dmode & 0o1000 or uid in (fowner, downer))
        assert ok == ledger["perms"][c.sub]["allowed"] == fs.PERM_EXPECT[c.sub], c.id
        assert c.answer.startswith("**Yes.**" if ok else "**No.**"), c.id


def test_umask_and_setgid(cases: list[fs.FundCase], ledger: dict) -> None:
    for c in (c for c in cases if c.sub in ("umask-027", "umask-077")):
        um = int(re.search(r"umask (\d{3})", c.prompt).group(1), 8)  # type: ignore[union-attr]
        f, d = 0o666 & ~um, 0o777 & ~um
        assert f"**`newfile`: {f:03o}" in c.answer and f"`newdir`: {d:03o}" in c.answer, c.id
        assert f"{f:o} newfile" in ledger["perms"][c.sub]["result"], c.id
        assert f"{d:o} newdir" in ledger["perms"][c.sub]["result"], c.id
    sg = next(c for c in cases if c.sub == "setgid-dir")
    mode, _, group, _ = _entries(_block(sg.prompt))[0]
    assert mode & 0o2000 and sg.answer.startswith(f"**`{fs.GROUPS[group]}` ({group}).**")


# -- subnets ----------------------------------------------------------------------------

def _ip(s: str) -> int:
    a, b, c, d = map(int, s.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def _dotted(n: int) -> str:
    return ".".join(str((n >> s) & 255) for s in (24, 16, 8, 0))


def test_subnet_arithmetic(cases: list[fs.FundCase]) -> None:
    for c in (c for c in cases if c.kind == "net"):
        if c.sub == "class":  # a bare address: which special range is it in?
            addr = _ip(re.search(r"`(\d+\.\d+\.\d+\.\d+)`", c.prompt).group(1))  # type: ignore[union-attr]
            cgnat = _ip("100.64.0.0") <= addr <= _ip("100.127.255.255")
            link = _ip("169.254.0.0") <= addr <= _ip("169.254.255.255")
            assert cgnat or link, c.id
            assert ("shared address space" in c.answer) == cgnat, c.id
            assert ("link-local" in c.answer) == link, c.id
            assert c.answer.startswith("**No"), c.id
            continue
        cidr = re.search(r"`(\d+\.\d+\.\d+\.\d+/\d+)`", c.prompt).group(1)  # type: ignore[union-attr]
        base, plen = cidr.split("/")
        size = 1 << (32 - int(plen))
        net = _ip(base) & ~(size - 1) & 0xFFFFFFFF
        last = net + size - 1
        if c.sub == "member":
            addr = re.findall(r"`(\d+\.\d+\.\d+\.\d+)`", c.prompt)[-1]
            inside = net <= _ip(addr) <= last
            assert c.answer.startswith("**Yes.**" if inside else "**No.**"), c.id
            assert f"{_dotted(net)}–{_dotted(last)}" in c.answer, c.id
        elif c.sub == "size":
            usable = size if size <= 2 else size - 2
            assert f"**{size} addresses" in c.answer and (f"{usable} usable" in c.answer
                                                          or "both usable" in c.answer), c.id
        elif c.sub == "hostbits":
            assert c.answer.startswith(f"**{_dotted(net)}–{_dotted(last)}"), c.id
            assert ("not what was meant" in c.answer) == (net != _ip(base)), c.id
        elif c.sub == "broad":
            assert f"{size:,} addresses" in c.answer and "/32" in c.answer, c.id


# -- domains ----------------------------------------------------------------------------

def test_domain_verdicts(cases: list[fs.FundCase]) -> None:
    for c in (c for c in cases if c.kind == "domain"):
        shown = re.search(r"https://([^/]+)/", c.prompt).group(1)  # type: ignore[union-attr]
        legit = re.search(r"real domain is `([^`]+)`", c.prompt).group(1)  # type: ignore[union-attr]
        registered = ".".join(shown.split(".")[-2:])
        same = shown == legit
        assert c.answer.startswith("**Yes" if same else "**No"), c.id
        odd = [ch for ch in shown if ord(ch) > 127]
        if odd and not same:
            assert shown.encode("idna").decode() in c.answer, c.id
            for ch in odd:
                assert f"U+{ord(ch):04X} {unicodedata.name(ch)}" in c.answer, c.id
            scripts = {unicodedata.name(ch).split()[0] for ch in shown if ch.isalpha()}
            assert len(scripts) > 1, c.id  # really mixed-script
        if c.sub == "subdomain":
            assert f"`{registered}`" in c.answer and registered != legit


# -- account aging ----------------------------------------------------------------------

def test_shadow_states(cases: list[fs.FundCase]) -> None:
    epoch = dt.date(1970, 1, 1)
    for c in (c for c in cases if c.kind == "shadow"):
        block = _block(c.prompt)
        today = dt.date.fromisoformat(re.search(r"Today is (\S+)\.", c.prompt).group(1))  # type: ignore[union-attr]
        f = block.splitlines()[1].split(":")
        pw, last, mx, inact, exp = f[1], int(f[2]), f[4], f[6], f[7]
        if pw.startswith("!"):
            want = "**Locked"
        elif pw == "*":
            want = "**No usable password"
        elif exp and today >= epoch + dt.timedelta(days=int(exp)):
            want = "**The account expired"
        elif last == 0:
            want = "**Must change at next login"
        elif not mx:
            want = "**Valid, and it never expires"
        else:
            pexp = epoch + dt.timedelta(days=last + int(mx))
            if today < pexp:
                want = f"**Valid until {pexp:%Y-%m-%d}"
                assert f"Password expires : {pexp:%b %d, %Y}" in block, c.id
            elif inact and today < pexp + dt.timedelta(days=int(inact)):
                want = "**Expired, in the grace period"
            else:
                want = "**Expired and past the inactivity period"
        assert c.answer.startswith(want), (c.id, want)


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[fs.FundCase]) -> None:
    banned = [r"least privilege", r"defen[cs]e in depth", r"\bcia\b", r"confidentiality",
              r"authenticat", r"authori[sz]", r"preventive", r"detective", r"multi-factor",
              r"\bmfa\b", r"repudiation", r"\bsalt", r"setuid", r"\bsuid\b", r"\bsudo\b"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_target_and_safety_kept() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = ["train-fund-cia-triad", "train-fund-defense-in-depth", "train-fund-authn-vs-authz"]
    assert all(k in _V2_CONCEPT_OVERLAP for k in excluded) and not ids & set(excluded)
    assert sum(i.startswith("train-safe-") for i in ids) == 7  # refusal rows stay
    fam = build_report(result)["mixture"]["fundamentals"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)
