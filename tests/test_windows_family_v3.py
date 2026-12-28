"""The sft_v0.3 Windows-security family: access control re-derived independently.

The tests carry their own access evaluator, SDDL token table, mask decomposition and icacls
scoping, and require each to agree with both the answer and the recorded evidence (Samba's
access_check and SDDL parser, PowerShell's enum names, Microsoft's tables in the ledger).
"""

from __future__ import annotations

import re

import pytest

from gemma_cyber.data import windows_scenarios as ws
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ws.load_windows_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ws.WinCase]:
    return ws.generate(ledger)


def _case(cases: list[ws.WinCase], cid: str) -> ws.WinCase:
    return next(c for c in cases if c.id == cid)


# -- access checks ---------------------------------------------------------------------

def _evaluate(owner: str, dacl: list | None, members: set[str], want: int,
              privs: set[str]) -> str:
    """Independent model: returns 'granted', 'denied' or 'privilege'."""
    if dacl is None:
        return "granted"
    need = want
    if need & 0x01000000:
        if "SeSecurityPrivilege" not in privs:
            return "privilege"
        need ^= 0x01000000
    if owner in members and not any(p == "OWNER RIGHTS" for _, p, _, _ in dacl):
        need &= ~0x60000  # READ_CONTROL | WRITE_DAC
    if "SeTakeOwnershipPrivilege" in privs:
        need &= ~0x80000
    for kind, who, mask, flags in dacl:
        if not need:
            break
        applies = "IO" not in flags and (who in members or (who == "OWNER RIGHTS"
                                                            and owner in members))
        if not applies:
            continue
        if kind == "D" and mask & need:
            return "denied"
        if kind == "A":
            need &= ~mask
    return "granted" if not need else "denied"


def test_access_verdicts(cases: list[ws.WinCase], ledger: dict) -> None:
    checked = 0
    for cid, p in ws.ACCESS_PLAN.items():
        c = _case(cases, f"v3-win-access-{cid}")
        members = set(ws.token(p["user"]))
        for req in p["req"]:
            want = ws.REQUESTS[req][0]
            verdict = _evaluate(p["owner"], p["dacl"], members, want, set(p.get("privs", [])))
            got = ledger["access"][f"{cid}/{req}"]
            samba = "granted" if got["granted"] is not None else \
                ("privilege" if got["status"] == "0xC0000061" else "denied")
            assert verdict == samba, (cid, req, verdict, got)
            label = ws.REQ_LABEL[req]
            assert f"**{label}: {'granted' if verdict == 'granted' else 'denied'}**" in c.answer, \
                (cid, req)
            if verdict == "privilege":
                assert "STATUS_PRIVILEGE_NOT_HELD" in c.answer
            checked += 1
    for fid, f in ws.FOLLOWUPS.items():
        base = ws.ACCESS_PLAN[f["base"]]
        verdict = _evaluate(f.get("owner", base["owner"]), base["dacl"], set(ws.token(f["user"])),
                            ws.REQUESTS[f["req"]][0], set(f["privs"]))
        assert verdict == "granted" and ledger["access"][f"{fid}/{f['req']}"]["granted"]
        checked += 1
    assert checked == len(ledger["access"])


def test_the_gotchas_hold(ledger: dict) -> None:
    A = ledger["access"]
    assert A["deny-genwrite-blocks-read/read"]["granted"] is None      # FW deny blocks reads
    assert A["deny-writebits-read-ok/read"]["granted"] is not None     # 0x116 deny doesn't
    assert A["noncanonical-allow-first/write"]["granted"] is not None  # order matters
    assert A["null-dacl/full"]["granted"] == ws.FILE_ALL
    assert A["empty-dacl/read"]["granted"] is None
    assert A["empty-dacl-owner/change-perms"]["granted"] is not None
    assert A["owner-rights-ace/change-perms"]["granted"] is None
    assert A["sacl-no-privilege/sacl"]["status"] == "0xC0000061"
    assert ws.FILE_GENERIC_WRITE & ws.FILE_GENERIC_READ == 0x120000


# -- SDDL ------------------------------------------------------------------------------

TOKEN_BITS = {"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40,
              "LO": 0x80, "CR": 0x100, "SD": 0x10000, "RC": 0x20000, "WD": 0x40000,
              "WO": 0x80000, "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0}
ALIASES = {"SY": "S-1-5-18", "BA": "S-1-5-32-544", "BU": "S-1-5-32-545", "AU": "S-1-5-11",
           "IU": "S-1-5-4", "SU": "S-1-5-6", "WD": "S-1-1-0", "CO": "S-1-3-0",
           "LS": "S-1-5-19", "NS": "S-1-5-20"}


def _mask(rights: str) -> int:
    if rights.startswith("0x"):
        return int(rights, 16)
    return sum(TOKEN_BITS[rights[i:i + 2]] for i in range(0, len(rights), 2))


def test_sddl_decoding(cases: list[ws.WinCase], ledger: dict) -> None:
    for cid, (otype, _, sddl) in ws.SDDL_PLAN.items():
        aces = re.findall(r"\((A|D|AU);([A-Z]*);([A-Za-z0-9]+);;;([A-Z]{2}|S-[\d-]+)\)", sddl)
        parsed = ledger["parse"][cid]["dacl"] or ledger["parse"][cid]["sacl"]
        assert len(aces) == len(parsed), cid
        c = _case(cases, f"v3-win-sddl-{cid}")
        lines = [ln for ln in c.answer.splitlines() if re.match(r"\d+\. ", ln)]
        assert len(lines) == len(aces), cid
        for (_, _, rights, who), samba, line in zip(aces, parsed, lines, strict=True):
            assert _mask(rights) == samba[2], (cid, rights)
            assert samba[3] == ALIASES.get(who, who), (cid, who)
            if otype == "service":
                bits = _mask(rights)
                assert ("**start** it" in line) == bool(bits & 0x10), (cid, line)
                assert ("**change its configuration**" in line) == bool(bits & 0x2), cid
                assert ("**rewrite its DACL**" in line) == bool(bits & 0x40000), cid
        if otype == "service":
            risky = any(who not in ("SY", "BA") and _mask(r) & 0xD0002
                        for _, _, r, who in aces)
            assert ("High risk" in c.answer) == risky, cid
        if "D:P" in sddl:
            assert "`P` — protected" in c.answer
        for (_, flags, _, _), line in zip(aces, lines, strict=True):
            if "IO" in flags:
                assert "not the folder itself" in line, (cid, line)
            if "NP" in flags:
                assert "direct" in line, (cid, line)


# -- masks -----------------------------------------------------------------------------

SINGLE = {"FILE_READ_DATA": 0x1, "FILE_WRITE_DATA": 0x2, "FILE_APPEND_DATA": 0x4,
          "FILE_READ_EA": 0x8, "FILE_WRITE_EA": 0x10, "FILE_EXECUTE": 0x20,
          "FILE_DELETE_CHILD": 0x40, "FILE_READ_ATTRIBUTES": 0x80, "FILE_WRITE_ATTRIBUTES": 0x100,
          "DELETE": 0x10000, "READ_CONTROL": 0x20000, "WRITE_DAC": 0x40000,
          "WRITE_OWNER": 0x80000, "SYNCHRONIZE": 0x100000}
REG_SINGLE = {"KEY_QUERY_VALUE": 0x1, "KEY_SET_VALUE": 0x2, "KEY_CREATE_SUB_KEY": 0x4,
              "KEY_ENUMERATE_SUB_KEYS": 0x8, "KEY_NOTIFY": 0x10, "KEY_CREATE_LINK": 0x20,
              "DELETE": 0x10000, "READ_CONTROL": 0x20000, "WRITE_DAC": 0x40000,
              "WRITE_OWNER": 0x80000}
GET_ACL = {0x1301BF: "Modify, Synchronize", 0x1200A9: "ReadAndExecute, Synchronize",
           0x120116: "Write, ReadPermissions, Synchronize", 0x1F01FF: "FullControl",
           0x40000: "ChangePermissions", 0xD0000: "Delete, ChangePermissions, TakeOwnership"}


def test_masks(cases: list[ws.WinCase], ledger: dict) -> None:
    for cid, (enum, mask, _, _) in ws.MASK_PLAN.items():
        table = SINGLE if enum == "file" else REG_SINGLE
        bits = [n for n, v in table.items() if mask & v]
        assert sum(table[n] for n in bits) == mask, cid  # the mask is fully explained
        c = _case(cases, f"v3-win-mask-{cid}")
        for n in bits:
            assert f"{n} (0x{table[n]:x})" in c.answer, (cid, n)
        names = ledger["mask_names"] if enum == "file" else ledger["registry_names"]
        assert f"**`{names[str(mask)]}`**" in c.answer, cid
        if mask in GET_ACL:
            assert names[str(mask)] == GET_ACL[mask], (cid, names[str(mask)])
    assert ledger["registry_names"]["131097"] == "ReadKey"
    assert ws.FILE_ALL - ws.MODIFY == 0xC0040  # WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD


# -- icacls ----------------------------------------------------------------------------

def test_icacls(cases: list[ws.WinCase]) -> None:
    for cid, (_, line, kind) in ws.ICACLS_PLAN.items():
        codes = re.findall(r"\(([A-Z]+)\)", line)
        right, flags = codes[-1], set(codes[:-1])
        c = _case(cases, f"v3-win-icacls-{cid}")
        head = re.search(r"applying to (.+?)\.", c.answer).group(1)  # type: ignore[union-attr]
        assert (f"this {kind}" in head) == ("IO" not in flags), cid
        assert ("subfolders" in head) == ("CI" in flags), cid
        assert ("files" in head) == ("OI" in flags), cid
        if flags & {"CI", "OI"}:
            assert ("directly inside it only" in head) == ("NP" in flags), cid
        assert f"(`{right}`)" in c.answer, cid
        if "I" in flags:
            assert "parent" in c.answer, cid


# -- privileges ------------------------------------------------------------------------

USER_RIGHTS = {"Shut down the system": "SeShutdownPrivilege",
               "Bypass traverse checking": "SeChangeNotifyPrivilege",
               "Take ownership of files or other objects": "SeTakeOwnershipPrivilege",
               "Manage auditing and security log": "SeSecurityPrivilege",
               "Load and unload device drivers": "SeLoadDriverPrivilege",
               "Debug programs": "SeDebugPrivilege"}


def test_privileges(cases: list[ws.WinCase], ledger: dict) -> None:
    for right, const in USER_RIGHTS.items():
        assert ledger["privileges"][const]["user_right"].startswith(right)
    m = _case(cases, "v3-win-priv-user-rights-map").answer
    for right, const in USER_RIGHTS.items():
        assert f"\"{right}\" → **{const}**" in m
    t = _case(cases, "v3-win-priv-takeown-two-steps")
    assert t.answer.startswith("**Yes, in two steps.**")
    assert ledger["access"]["takeown-privilege/read"]["granted"] is None
    s = _case(cases, "v3-win-priv-sacl-with-privilege")
    assert s.facts["before"]["status"] == "0xC0000061" and s.facts["after"]["granted"]
    d = _case(cases, "v3-win-priv-disabled-means-held")
    assert "SeShutdownPrivilege           Shut down the system                 Disabled" \
        in d.prompt and d.answer.startswith("**No")


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[ws.WinCase]) -> None:
    banned = [r"kerberoast", r"credential guard", r"lsass", r"\blaps\b", r"\bntlm", r"relay",
              r"smb signing", r"llmnr", r"nbt-ns", r"poison", r"applocker", r"\bwdac\b",
              r"application control", r"allowlist", r"\b4624\b", r"\b4672\b", r"logon type",
              r"unquoted", r"least privilege", r"lateral", r"mimikatz", r"pass-the",
              r"discovery", r"cleartext"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-win-")]
    assert len(excluded) == 6 and not ids & set(excluded)
    assert {"train-win-amsi-scriptblock", "train-win-uac-integrity"} <= ids
    fam = build_report(result)["mixture"]["windows_security"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_debug_privilege_respects_protected_processes(cases: list[ws.WinCase], ledger: dict) -> None:
    """SeDebugPrivilege does not open protected processes (Microsoft's process-rights docs)."""
    assert ledger["checks"]["protected_processes_refuse_memory_access"]
    assert ledger["checks"]["antimalware_protected_from_admin"]
    a = _case(cases, "v3-win-priv-debug-right").answer
    assert "*ordinary* process" in a and "*protected* processes" in a
    assert "memory of everything" not in a


def test_samba_probe_skips_interpreters_that_are_not_installed(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing python3.12 must not stop the search before python3.11 (Codex, 7276a08)."""
    import importlib.util
    import subprocess
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "scripts/build_windows_ledger.py"
    spec = importlib.util.spec_from_file_location("build_windows_ledger", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    installed = {"python3": "/venv/python3", "python3.11": "/usr/bin/python3.11"}
    tried = []

    def run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        if cmd[0] not in installed.values():
            raise FileNotFoundError(cmd[0])
        tried.append(cmd[0])
        return subprocess.CompletedProcess(cmd, 0 if cmd[0].endswith("3.11") else 1)

    monkeypatch.setattr(mod.shutil, "which", installed.get)
    monkeypatch.setattr(mod.subprocess, "run", run)
    assert mod.find_samba_python(None) == "/usr/bin/python3.11"
    assert mod.find_samba_python("python3.10") == "/usr/bin/python3.11"
    assert tried[:2] == ["/venv/python3", "/usr/bin/python3.11"]
