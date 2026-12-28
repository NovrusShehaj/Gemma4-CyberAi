"""The sft_v0.3 privilege-escalation family: policy verdicts re-derived independently.

The tests carry their own sudoers evaluator (last match wins; exact, empty, absent and
wildcard arguments; run-as lists; host fields), a model of sudo's environment handling
(env_reset, env_keep, secure_path, and glibc stripping loader variables from setuid
programs), a structural check of systemd-analyze's findings against the unit file, a
capability-bit table and POSIX ACL mask arithmetic — each must agree with both the answer
and what the real tool decided.
"""

from __future__ import annotations

import fnmatch
import re

import pytest

from gemma_cyber.data import privesc_scenarios as ps
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ps.load_privesc_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ps.PrivCase]:
    return ps.generate(ledger)


def _case(cases: list[ps.PrivCase], cid: str) -> ps.PrivCase:
    return next(c for c in cases if c.id == cid)


# -- sudoers ---------------------------------------------------------------------------

def _rules(policy: str) -> list[dict]:
    out = []
    for ln in policy.strip().splitlines():
        m = re.match(r"(\S+)\s+(\S+)=\((\S+)\)\s+(NOPASSWD:\s+)?(.*)$", ln)
        assert m, ln
        who, host, runas, nopw, cmd = m.groups()
        neg = cmd.startswith("!")
        cmd = cmd.lstrip("!")
        path, _, args = cmd.partition(" ")
        out.append({"who": who, "host": host, "runas": runas.split(","), "neg": neg,
                    "path": path, "args": args if args else None, "nopasswd": bool(nopw)})
    return out


def _allowed(policy: str, user: str, host: str, runas: str | None, argv: list[str]) -> bool:
    groups = ps.USERS[user][1]
    verdict = False
    for r in _rules(policy):
        if not (r["who"] == user or (r["who"].startswith("%") and r["who"][1:] in groups)):
            continue
        if r["host"] not in ("ALL", host):
            continue
        if (runas or "root") not in r["runas"] and "ALL" not in r["runas"]:
            continue
        if r["path"] != "ALL":
            if argv[0] != r["path"]:
                continue
            given = " ".join(argv[1:])
            if r["args"] == '""':
                if given:
                    continue
            elif r["args"] is not None and not fnmatch.fnmatchcase(given, r["args"]):
                continue
        verdict = not r["neg"]  # the last matching entry wins
    return verdict


def test_sudoers(cases: list[ps.PrivCase], ledger: dict) -> None:
    for cid, p in ps.SUDO_PLAN.items():
        got = [x["allowed"] for x in ledger["sudo"][cid]["queries"]]
        want = [_allowed(p["policy"], *q) for q in p["queries"]]
        assert got == want, (cid, want, got)
        lines = [ln for ln in _case(cases, f"v3-privesc-sudo-{cid}").answer.splitlines()
                 if ln.startswith("- `sudo -l")]
        for ln, w in zip(lines, want, strict=True):
            assert ("**allowed**" in ln) == w and ("**refused**" in ln) == (not w), (cid, ln)
    listing = "\n".join(ledger["sudo"]["group-nopasswd"]["listing"])
    assert "NOPASSWD: /usr/bin/apt-get update" in listing


# -- sudo environment ------------------------------------------------------------------

GLIBC_UNSECURE = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"}  # stripped for setuid programs


def test_environment(cases: list[ps.PrivCase], ledger: dict) -> None:
    for cid, p in ps.ENV_PLAN.items():
        keep = set()
        secure = None
        for d in p["defaults"]:
            m = re.match(r'Defaults env_keep \+= "(\w+)"', d)
            if m:
                keep.add(m.group(1))
            m = re.match(r'Defaults secure_path="([^"]+)"', d)
            if m:
                secure = m.group(1)
        seen_by_sudo = {k: v for k, v in ps.CALLER_ENV.items() if k not in GLIBC_UNSECURE}
        want = {"REPORT_MODE": seen_by_sudo.get("REPORT_MODE") if "REPORT_MODE" in keep else None,
                "PATH": secure,
                "LD_PRELOAD": seen_by_sudo.get("LD_PRELOAD") if "LD_PRELOAD" in keep else None}
        got = ledger["env"][cid]["env"]
        assert {k: got[k] for k in want} == want, (cid, got)
        assert got["SUDO_USER"] == "alice"
        a = _case(cases, f"v3-privesc-env-{cid}").answer
        for k, v in want.items():
            assert (f"- `{k}`: `{v}`" if v else f"- `{k}`: **removed**") in a, (cid, k)
    assert all(ledger["sources"]["glibc_unsecvars"]["text_checks"].values())


# -- systemd units ---------------------------------------------------------------------

def _expected_flags(unit: str) -> set[str]:
    has = {ln.split("=", 1)[0]: ln.split("=", 1)[1] for ln in unit.splitlines() if "=" in ln}
    flags = set()
    if "User" not in has and "DynamicUser" not in has:
        flags.add("User=/DynamicUser=")
    if has.get("NoNewPrivileges") != "yes":
        flags.add("NoNewPrivileges=")
    for k in ("ProtectSystem", "ProtectHome", "PrivateTmp"):
        if k not in has:
            flags.add(f"{k}=")
    if "CapabilityBoundingSet" not in has or "CAP_SYS_ADMIN" in has["CapabilityBoundingSet"]:
        flags.add("CapabilityBoundingSet=~CAP_SYS_ADMIN")
    if has.get("AmbientCapabilities"):
        flags.add("AmbientCapabilities=")
    return flags


def test_units(cases: list[ps.PrivCase], ledger: dict) -> None:
    U = ledger["units"]
    for cid, p in ps.UNIT_PLAN.items():
        unit = ps.UNIT_BASE + p["extra"]
        flagged = {x["name"] for x in U[cid]["failing"]} & set(ps.WATCH)
        assert flagged == _expected_flags(unit), (cid, flagged)
        a = _case(cases, f"v3-privesc-unit-{cid}").answer
        assert f"**{U[cid]['score']} {U[cid]['verdict']}**" in a
        for name in flagged:
            assert f"`{name}`" in a.split("Not flagged")[0], (cid, name)
    s = {k: v["score"] for k, v in U.items()}
    assert s["bare"] > s["user-nnp"] > s["fs-ro"] > s["hardened"]
    assert s["bind-cap"] < s["user-nnp"]


# -- capabilities ----------------------------------------------------------------------

CAP_BITS = {10: "cap_net_bind_service", 12: "cap_net_admin", 13: "cap_net_raw"}


def test_capabilities(cases: list[ps.PrivCase], ledger: dict) -> None:
    for cid, p in ps.CAP_PLAN.items():
        if "mask" not in p:
            continue
        v = int(p["mask"], 16)
        names = [CAP_BITS[b] for b in range(64) if v >> b & 1]
        assert ledger["caps"][cid]["decoded"] == names, cid
        a = _case(cases, f"v3-privesc-cap-{cid}").answer
        for n in names:
            assert f"**{n}**" in a
    assert ledger["caps"]["file-cap"]["getcap"] == "/usr/local/sbin/webd cap_net_bind_service=ep"
    sets = {x.split()[0].rstrip(":"): int(x.split()[1], 16)
            for x in ledger["caps"]["sets"]["status"]}
    assert sets["CapEff"] == sets["CapPrm"] == 0 and sets["CapBnd"] != 0
    assert _case(cases, "v3-privesc-cap-sets").answer.startswith("**None.**")


# -- ACL masks -------------------------------------------------------------------------

def _and(a: str, b: str) -> str:
    return "".join(x if x == y else "-" for x, y in zip(a, b, strict=True))


def test_acl(cases: list[ps.PrivCase], ledger: dict) -> None:
    # mask-chmod: mask starts as the union of group-class entries (r-- group, rw- nobody = rw-),
    # then `chmod g-w` removes w from the mask
    union = "".join(x if x != "-" else y for x, y in zip("r--", "rw-", strict=True))  # rw-
    mask = union.replace("w", "-")  # chmod g-w clears w in the mask
    eff = _and("rw-", mask)
    r = ledger["acl"]["mask-chmod"]
    assert (r["effective"], r["write_ok"]) == (eff, "w" in eff) == ("r--", False)
    # default ACL: new file's mask = group bits of the create mode 0666 -> rw-
    eff2 = _and("rwx", "rw-")
    r2 = ledger["acl"]["default-acl"]
    assert (r2["effective"], r2["write_ok"]) == (eff2, "w" in eff2) == ("rw-", True)
    assert _case(cases, "v3-privesc-acl-mask-chmod").answer.startswith("**No")
    assert _case(cases, "v3-privesc-acl-default-acl").answer.startswith("**`nobody` can write")


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[ps.PrivCase]) -> None:
    banned = [r"\bsuid\b", r"gtfobins", r"shell escape", r"spawn", r"\bvim\b", r"\bcron",
              r"writable script", r"unquoted", r"search order", r"\bdll\b", r"hijack",
              r"enumerat", r"linpeas", r"cap_setuid", r"root shell", r"kernel exploit",
              r"potato", r"-perm -4000", r"exploit"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-privesc-")]
    assert len(excluded) == 3 and not ids & set(excluded)
    assert "train-privesc-windows-seimpersonate" in ids
    fam = build_report(result)["mixture"]["privilege_escalation"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_which_of_these_prompts_list_their_candidates(cases: list[ps.PrivCase]) -> None:
    """A "which of these" question must show every command its answer evaluates."""
    for cid, p in ps.SUDO_PLAN.items():
        c = next(x for x in cases if x.id == f"v3-privesc-sudo-{cid}")
        if "these" in p["ask"]:
            for q in p["queries"]:
                assert f"- `{' '.join(q[3])}`" in c.prompt, (c.id, q[3])
