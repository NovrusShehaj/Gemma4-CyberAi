"""Windows access-control scenarios for the sft_v0.3 windows_security family.

Every verdict and decoding an answer states comes from a real implementation or a
first-party table, recorded in data/knowledge/windows_ledger.json by
scripts/build_windows_ledger.py:

* access checks — Samba's `access_check` (its implementation of the Windows algorithm),
  run on each scenario's security descriptor and token;
* SDDL — parsed by Samba; rights, ACE flags, SID aliases and service rights named from
  Microsoft's SDDL and service documentation, numeric values from the SDK headers (Wine);
* access-mask names — PowerShell 7's `FileSystemRights` / `RegistryRights` enums, which
  are what `Get-Acl` prints;
* icacls codes and privileges — Microsoft's icacls and privilege-constant documentation.

The answers walk the ACEs with the documented rules (`walk`), and the ledger build refuses
to finish unless that walk agrees with Samba for every case.

The benchmark's Windows items (`RESERVED`) are not taught here.
"""

from __future__ import annotations

import json
import random
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/windows_ledger.json"

RESERVED: dict[str, str] = {
    "v1 win-0001 / v3 kerb-tactic": "Kerberoasting",
    "v2 win-0101": "Credential Guard, reading credentials from memory",
    "v2 win-0102 / win-0103": "NTLM relay, SMB signing",
    "v2 win-0104": "LLMNR / NBT-NS poisoning",
    "v2 win-0105": "application control / allowlisting (WDAC, AppLocker)",
    "v2 win-0106": "LAPS",
    "v2 log-0102": "4624 / 4672, logon types, unusual privileged logons",
    "v2 privesc-0104": "unquoted service paths",
    "v2 fund-0102 / net-0106": "least privilege, segmentation",
}

DOMAIN = "S-1-5-21-2847105913-1690240518-3317758204"


def dsid(rid: int) -> str:
    return f"{DOMAIN}-{rid}"


PRINCIPALS: dict[str, str] = {
    "CORP\\alice": dsid(1105), "CORP\\bob": dsid(1106), "CORP\\dana": dsid(1107),
    "CORP\\lee": dsid(1108), "CORP\\sam": dsid(1109), "CORP\\priya": dsid(1110),
    "CORP\\Domain Users": dsid(513), "CORP\\Finance": dsid(1210),
    "CORP\\Contractors": dsid(1211), "CORP\\Payroll-Admins": dsid(1212),
    "CORP\\Helpdesk": dsid(1213), "CORP\\Auditors": dsid(1214),
    "Everyone": "S-1-1-0", "BUILTIN\\Users": "S-1-5-32-545",
    "BUILTIN\\Administrators": "S-1-5-32-544",
    "NT AUTHORITY\\Authenticated Users": "S-1-5-11", "NT AUTHORITY\\INTERACTIVE": "S-1-5-4",
    "NT AUTHORITY\\SYSTEM": "S-1-5-18", "NT AUTHORITY\\SERVICE": "S-1-5-6",
    "NT AUTHORITY\\LOCAL SERVICE": "S-1-5-19", "NT AUTHORITY\\NETWORK SERVICE": "S-1-5-20",
    "CREATOR OWNER": "S-1-3-0", "OWNER RIGHTS": "S-1-3-4",
}
SID_NAME = {v: k for k, v in PRINCIPALS.items()}
BASE_GROUPS = ["CORP\\Domain Users", "Everyone", "BUILTIN\\Users", "NT AUTHORITY\\INTERACTIVE",
               "NT AUTHORITY\\Authenticated Users"]
USER_GROUPS = {"alice": ["CORP\\Finance"], "bob": [], "dana": ["CORP\\Contractors"],
               "lee": ["CORP\\Helpdesk"], "sam": ["CORP\\Finance", "CORP\\Payroll-Admins"],
               "priya": ["CORP\\Auditors"]}


def token(user: str) -> list[str]:
    return [f"CORP\\{user}"] + BASE_GROUPS + USER_GROUPS[user]


# file and standard rights (values checked against the SDK headers in the ledger)
FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ALL = 0x120089, 0x120116, 0x1F01FF
READ_EXECUTE, MODIFY, WRITE_BITS = 0x1200A9, 0x1301BF, 0x116
DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER = 0x10000, 0x20000, 0x40000, 0x80000
ACCESS_SYSTEM_SECURITY = 0x01000000

REQUESTS: dict[str, tuple[int, str]] = {
    "read": (FILE_GENERIC_READ, "open {o} for reading (FILE_GENERIC_READ, 0x120089)"),
    "write": (FILE_GENERIC_WRITE, "open {o} for writing (FILE_GENERIC_WRITE, 0x120116)"),
    "read-write": (FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                   "open {o} for reading and writing (0x12019f)"),
    "data": (0x3, "read and write the data of {o} — FILE_READ_DATA | FILE_WRITE_DATA (0x3)"),
    "delete": (DELETE, "delete {o} (DELETE, 0x10000)"),
    "change-perms": (WRITE_DAC, "change the permissions of {o} (WRITE_DAC, 0x40000)"),
    "take-owner": (WRITE_OWNER, "take ownership of {o} (WRITE_OWNER, 0x80000)"),
    "full": (FILE_ALL, "open {o} with full control (0x1f01ff)"),
    "sacl": (ACCESS_SYSTEM_SECURITY, "read the audit settings (SACL) of {o} "
                                     "(ACCESS_SYSTEM_SECURITY, 0x1000000)"),
}
REQ_LABEL = {"read": "Read", "write": "Write", "read-write": "Read and write",
             "data": "Read/write data", "delete": "Delete", "change-perms": "Change permissions",
             "take-owner": "Take ownership", "full": "Full control",
             "sacl": "Audit settings (SACL)"}
PRIV_BITS = {"SeTakeOwnershipPrivilege": "SEC_PRIV_TAKE_OWNERSHIP_BIT",
             "SeSecurityPrivilege": "SEC_PRIV_SECURITY_BIT",
             "SeDebugPrivilege": "SEC_PRIV_DEBUG_BIT"}

Ace = tuple[str, str, int, str]  # (A|D, principal, mask, flags e.g. "", "ID", "OICIIO")


@dataclass
class WinCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_windows_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"windows ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. access checks
# ----------------------------------------------------------------------------------

#: id -> object, owner, dacl (None = null DACL), user, requests, privileges, lesson
ACCESS_PLAN: dict[str, dict[str, Any]] = {
    "deny-genwrite-blocks-read": {
        "obj": "D:\\Shares\\Finance\\q3-forecast.xlsx", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "CORP\\Contractors", FILE_GENERIC_WRITE, ""),
                 ("A", "NT AUTHORITY\\Authenticated Users", READ_EXECUTE, ""),
                 ("A", "CORP\\Finance", MODIFY, "")],
        "user": "dana", "req": ["read"],
        "lesson": "FILE_GENERIC_WRITE (0x120116) contains READ_CONTROL and SYNCHRONIZE, which "
                  "every read open also asks for — so denying it blocks reading too. To stop "
                  "only writes, deny the write bits `0x116`"},
    "deny-writebits-read-ok": {
        "obj": "D:\\Shares\\Finance\\q3-forecast.xlsx", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "CORP\\Contractors", WRITE_BITS, ""),
                 ("A", "NT AUTHORITY\\Authenticated Users", READ_EXECUTE, ""),
                 ("A", "CORP\\Finance", MODIFY, "")],
        "user": "dana", "req": ["read"],
        "lesson": "a deny ACE only matters if it shares a bit with what is being asked for; "
                  "`0x116` (write data, append, write EA and attributes) shares none with a read"},
    "deny-writebits-write": {
        "obj": "D:\\Shares\\Finance\\budget-2027.xlsx", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "CORP\\Contractors", WRITE_BITS, ""),
                 ("A", "NT AUTHORITY\\Authenticated Users", READ_EXECUTE, ""),
                 ("A", "CORP\\Contractors", MODIFY, "")],
        "user": "dana", "req": ["write"],
        "lesson": "the deny is checked before the group's own Modify grant, because explicit "
                  "deny ACEs come first in the preferred order"},
    "noncanonical-allow-first": {
        "obj": "D:\\Shares\\Engineering\\release-notes.md", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "BUILTIN\\Users", MODIFY, ""), ("D", "CORP\\Contractors", WRITE_BITS, "")],
        "user": "dana", "req": ["write"],
        "lesson": "evaluation is strictly in ACE order and stops once everything asked for is "
                  "granted, so a deny placed *after* a matching allow never takes effect. "
                  "Microsoft's preferred order puts explicit denies before explicit allows; a "
                  "DACL like this one was written out of order and should be rewritten"},
    "explicit-allow-beats-inherited-deny": {
        "obj": "D:\\Shares\\HR\\handbook-2027.pdf", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "CORP\\alice", FILE_GENERIC_READ, ""),
                 ("D", "CORP\\Finance", FILE_ALL, "ID"),
                 ("A", "BUILTIN\\Users", READ_EXECUTE, "ID")],
        "user": "alice", "req": ["read"],
        "lesson": "explicit ACEs are placed before inherited ones, so an explicit allow beats "
                  "an inherited deny — \"deny always wins\" only holds among ACEs of the same "
                  "kind"},
    "explicit-deny-over-inherited-allow": {
        "obj": "D:\\Shares\\IT\\runbooks\\restore.docx", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "CORP\\lee", DELETE, ""), ("A", "CORP\\Helpdesk", MODIFY, "ID")],
        "user": "lee", "req": ["delete"],
        "lesson": "the explicit deny on this one file overrides what the folder lets the "
                  "Helpdesk group do"},
    "explicit-deny-other-right": {
        "obj": "D:\\Shares\\IT\\runbooks\\failover.docx", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "CORP\\lee", DELETE, ""), ("A", "CORP\\Helpdesk", MODIFY, "ID")],
        "user": "lee", "req": ["write"],
        "lesson": "denying DELETE doesn't deny anything else; the inherited Modify still "
                  "lets lee edit the file"},
    "null-dacl": {
        "obj": "C:\\ProgramData\\BuildAgent\\agent.conf", "owner": "BUILTIN\\Administrators",
        "dacl": None, "user": "bob", "req": ["full"],
        "lesson": "a null DACL (`D:NO_ACCESS_CONTROL`) means no access control at all — "
                  "anyone gets anything, including the right to change the permissions. Don't "
                  "confuse it with an empty DACL (`D:`), which grants nothing"},
    "empty-dacl": {
        "obj": "C:\\ProgramData\\BuildAgent\\token.cache", "owner": "BUILTIN\\Administrators",
        "dacl": [], "user": "bob", "req": ["read"],
        "lesson": "an empty DACL has no ACEs to grant anything, so every request is denied "
                  "(only the owner keeps a way back in)"},
    "empty-dacl-owner": {
        "obj": "D:\\Shares\\Finance\\alice-notes.txt", "owner": "CORP\\alice",
        "dacl": [], "user": "alice", "req": ["change-perms", "read"],
        "lesson": "the owner implicitly gets READ_CONTROL and WRITE_DAC — enough to rewrite the "
                  "DACL — but nothing else until an ACE grants the owner more"},
    "owner-rights-ace": {
        "obj": "D:\\Shares\\Finance\\alice-ledger.xlsx", "owner": "CORP\\alice",
        "dacl": [("A", "OWNER RIGHTS", FILE_GENERIC_READ, ""),
                 ("A", "BUILTIN\\Administrators", FILE_ALL, "")],
        "user": "alice", "req": ["change-perms", "read"],
        "lesson": "an ACE for OWNER RIGHTS (`S-1-3-4`) replaces the owner's implicit "
                  "READ_CONTROL and WRITE_DAC, so the owner gets only what that ACE grants — a "
                  "way to stop owners from changing permissions"},
    "accumulate": {
        "obj": "D:\\Shares\\Finance\\invoices.csv", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "BUILTIN\\Users", FILE_GENERIC_READ, ""),
                 ("A", "CORP\\Finance", WRITE_BITS, "")],
        "user": "alice", "req": ["read-write"],
        "lesson": "rights add up across allow ACEs: no single entry grants read and write, "
                  "together they do"},
    "not-covered": {
        "obj": "D:\\Shares\\Finance\\invoices.csv", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "BUILTIN\\Users", FILE_GENERIC_READ, ""),
                 ("A", "CORP\\Finance", WRITE_BITS, "")],
        "user": "bob", "req": ["write"],
        "lesson": "no deny ACE is needed to refuse access: whatever no allow ACE grants is "
                  "denied when the list runs out"},
    "inherit-only-skip": {
        "obj": "D:\\Shares\\Projects (the folder itself)", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "CREATOR OWNER", FILE_ALL, "OICIIO"),
                 ("A", "BUILTIN\\Users", MODIFY, "OICIIO"),
                 ("A", "NT AUTHORITY\\SYSTEM", FILE_ALL, "OICI"),
                 ("A", "BUILTIN\\Administrators", FILE_ALL, "OICI")],
        "user": "bob", "req": ["write"],
        "lesson": "inherit-only (IO) ACEs exist to be copied to files and subfolders; they "
                  "grant nothing on the folder they sit on"},
    "deny-not-in-token": {
        "obj": "D:\\Shares\\Legal\\retention-policy.pdf", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "CORP\\Contractors", FILE_ALL, ""),
                 ("A", "BUILTIN\\Users", READ_EXECUTE, "")],
        "user": "bob", "req": ["read"],
        "lesson": "an ACE only applies if its SID is in the requester's token"},
    "deny-everyone": {
        "obj": "D:\\Shares\\Finance\\audit-trail.log", "owner": "BUILTIN\\Administrators",
        "dacl": [("D", "Everyone", DELETE, ""), ("A", "CORP\\alice", FILE_ALL, "")],
        "user": "alice", "req": ["delete", "read"],
        "lesson": "Everyone (`S-1-1-0`) is in every token, so a deny for Everyone overrides "
                  "even a full-control grant to a named user — for that one right only"},
    "authenticated-users-exposure": {
        "obj": "D:\\Shares\\Payroll\\salaries-2027.csv", "owner": "CORP\\Payroll-Admins",
        "dacl": [("A", "CORP\\Payroll-Admins", MODIFY, ""),
                 ("A", "NT AUTHORITY\\Authenticated Users", FILE_GENERIC_READ, "")],
        "user": "priya", "req": ["read"],
        "lesson": "Authenticated Users is in the token of every account that has signed in, "
                  "so this ACE exposes the salary file to the whole domain. Grant read to "
                  "Payroll-Admins (or a dedicated group) instead"},
    "partial-then-deny": {
        "obj": "D:\\Shares\\Engineering\\build.lock", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "BUILTIN\\Users", 0x1, ""), ("D", "CORP\\Contractors", 0x3, ""),
                 ("A", "CORP\\dana", 0x2, "")],
        "user": "dana", "req": ["data"],
        "lesson": "a deny only bites on rights still outstanding — read data was already "
                  "granted, but write data was not, so the deny on 0x3 refuses the request"},
    "takeown-privilege": {
        "obj": "D:\\Shares\\Archive\\2019\\orphaned.vhdx", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "NT AUTHORITY\\SYSTEM", FILE_ALL, ""),
                 ("A", "BUILTIN\\Administrators", FILE_ALL, "")],
        "user": "lee", "privs": ["SeTakeOwnershipPrivilege"], "req": ["take-owner", "read"],
        "lesson": "SeTakeOwnershipPrivilege grants WRITE_OWNER without any ACE — and nothing "
                  "else"},
    "sacl-no-privilege": {
        "obj": "D:\\Shares\\Finance\\q3-forecast.xlsx", "owner": "BUILTIN\\Administrators",
        "dacl": [("A", "CORP\\Auditors", FILE_ALL, "")],
        "user": "priya", "req": ["sacl"],
        "lesson": "no DACL entry can grant ACCESS_SYSTEM_SECURITY; it needs "
                  "SeSecurityPrivilege (\"Manage auditing and security log\"), so the check "
                  "fails with STATUS_PRIVILEGE_NOT_HELD rather than access denied"},
    "debug-not-files": {
        "obj": "C:\\ProgramData\\Vendor\\license.dat", "owner": "NT AUTHORITY\\SYSTEM",
        "dacl": [("A", "NT AUTHORITY\\SYSTEM", FILE_ALL, ""),
                 ("A", "BUILTIN\\Administrators", FILE_ALL, "")],
        "user": "lee", "privs": ["SeDebugPrivilege"], "req": ["read"],
        "lesson": "SeDebugPrivilege overrides the DACL on processes, not on files"},
}

#: second-stage checks that depend on an earlier result (owner changed by the privilege)
FOLLOWUPS: dict[str, dict[str, Any]] = {
    "takeown-then-dac": {"base": "takeown-privilege", "owner": "CORP\\lee", "user": "lee",
                         "req": "change-perms", "privs": ["SeTakeOwnershipPrivilege"]},
    "sacl-with-privilege": {"base": "sacl-no-privilege", "user": "priya", "req": "sacl",
                            "privs": ["SeSecurityPrivilege"]},
}


def _sddl_sid(principal: str) -> str:
    return PRINCIPALS[principal]


def dacl_sddl(owner: str, dacl: list[Ace] | None) -> str | None:
    if dacl is None:
        return None
    aces = "".join(f"({t};{f};0x{m:x};;;{_sddl_sid(p)})" for t, p, m, f in dacl)
    return f"O:{_sddl_sid(owner)}G:SYD:{aces}"


def access_specs() -> list[dict[str, Any]]:
    out = []
    for cid, p in ACCESS_PLAN.items():
        for req in p["req"]:
            out.append(_spec(f"{cid}/{req}", p["owner"], p["dacl"], p["user"], req,
                             p.get("privs", [])))
    for fid, f in FOLLOWUPS.items():
        base = ACCESS_PLAN[f["base"]]
        out.append(_spec(f"{fid}/{f['req']}", f.get("owner", base["owner"]), base["dacl"],
                         f["user"], f["req"], f["privs"]))
    return out


def _spec(sid: str, owner: str, dacl: list[Ace] | None, user: str, req: str,
          privs: list[str]) -> dict[str, Any]:
    spec: dict[str, Any] = {"id": sid, "sids": [PRINCIPALS[g] for g in token(user)],
                            "privs": [PRIV_BITS[x] for x in privs],
                            "desired": REQUESTS[req][0]}
    if dacl is None:
        spec.update(null_dacl=True, owner=_sddl_sid(owner))
    else:
        spec["sddl"] = dacl_sddl(owner, dacl)
    return spec


def walk(owner: str, dacl: list[Ace] | None, user: str, desired: int,
         privs: list[str]) -> tuple[bool, str | None, list[str]]:
    """The documented algorithm. Returns (granted, failure status, trace lines)."""
    toks = set(token(user))
    trace: list[str] = []
    if dacl is None:
        return True, None, ["The DACL is null, so no access check is made."]
    left = desired
    if left & ACCESS_SYSTEM_SECURITY:
        if "SeSecurityPrivilege" not in privs:
            return False, "0xC0000061", [
                "ACCESS_SYSTEM_SECURITY is requested and the token lacks SeSecurityPrivilege."]
        left &= ~ACCESS_SYSTEM_SECURITY
        trace.append("SeSecurityPrivilege covers ACCESS_SYSTEM_SECURITY.")
    owner_rights = any(p == "OWNER RIGHTS" for _, p, _, _ in dacl)
    if owner in toks and left & (READ_CONTROL | WRITE_DAC):
        if owner_rights:
            trace.append("The requester is the owner, but an OWNER RIGHTS ACE is present, so "
                         "the owner's implicit READ_CONTROL/WRITE_DAC don't apply.")
        else:
            left &= ~(READ_CONTROL | WRITE_DAC)
            trace.append(f"As owner, `{owner}` implicitly gets READ_CONTROL and WRITE_DAC.")
    if left & WRITE_OWNER and "SeTakeOwnershipPrivilege" in privs:
        left &= ~WRITE_OWNER
        trace.append("SeTakeOwnershipPrivilege grants WRITE_OWNER.")
    if not left:
        return True, None, trace
    for i, (t, p, m, f) in enumerate(dacl, 1):
        label = f"entry {i} ({'Deny' if t == 'D' else 'Allow'} `{p}`)"
        if "IO" in f:
            trace.append(f"{label}: inherit-only, skipped.")
            continue
        if p == "OWNER RIGHTS":
            if owner not in toks:
                trace.append(f"{label}: not the owner, skipped.")
                continue
        elif p not in toks:
            trace.append(f"{label}: not in the token, skipped.")
            continue
        if t == "D":
            if m & left:
                trace.append(f"{label}: denies 0x{m & left:x} of what is still needed → "
                             "**denied**.")
                return False, "0xC0000022", trace
            trace.append(f"{label}: matches, but denies nothing still needed.")
            continue
        if m & left:
            left &= ~m
            if not left:
                trace.append(f"{label}: grants the rest → **granted**.")
                return True, None, trace
            trace.append(f"{label}: grants part; still needed 0x{left:x}.")
        else:
            trace.append(f"{label}: grants nothing still needed.")
    trace.append(f"End of the DACL with 0x{left:x} still not granted → **denied**.")
    return False, "0xC0000022", trace


def _rights(mask: int, names: dict[str, str]) -> str:
    return f"{names.get(str(mask), hex(mask))} (0x{mask:x})"


def _dacl_table(dacl: list[Ace], names: dict[str, str]) -> str:
    rows = ["| # | Type | Principal | Rights | Applies | Inherited |", "|---|---|---|---|---|---|"]
    for i, (t, p, m, f) in enumerate(dacl, 1):
        applies = "subfolders and files only (IO)" if "IO" in f else \
            ("this folder, subfolders and files" if "OI" in f and "CI" in f else "this object")
        rows.append(f"| {i} | {'Deny' if t == 'D' else 'Allow'} | {p} | {_rights(m, names)} | "
                    f"{applies} | {'yes' if 'ID' in f else 'no'} |")
    return "\n".join(rows)


def _access_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> WinCase:
    names = L["mask_names"]
    user = p["user"]
    privs = p.get("privs", [])
    groups = ", ".join(token(user)[1:])
    if p["dacl"] is None:
        acl = "The file has a **null DACL** — its SDDL is `D:NO_ACCESS_CONTROL`."
    elif not p["dacl"]:
        acl = "The file has an **empty DACL** — its SDDL is `D:` (a DACL with no ACEs)."
    else:
        acl = "Its DACL, in order:\n\n" + _dacl_table(p["dacl"], names)
    asks = " and to ".join(REQUESTS[r][1].format(o=f"`{p['obj']}`" if i == 0 else "it")
                           for i, r in enumerate(p["req"]))
    priv_line = (f" Its token also holds {', '.join(f'`{x}`' for x in privs)} (enabled)."
                 if privs else "")
    prompt = (f"`CORP\\{user}` tries to {asks}. Owner: `{p['owner']}`. "
              f"{acl}\n\n`whoami /groups` for {user}: {groups}.{priv_line}\n"
              + _pick(rng, ["Is access granted? Walk the check.", "Granted or denied — and "
                            "which entry decides?", "What does the access check return?"]))
    parts, facts = [], {}
    for r in p["req"]:
        granted, status, trace = walk(p["owner"], p["dacl"], user, REQUESTS[r][0], privs)
        res = L["access"][f"{cid}/{r}"]
        facts[r] = {"granted": granted, "status": status}
        head = (f"**{REQ_LABEL[r]}: granted**" if granted else
                f"**{REQ_LABEL[r]}: denied** (`{res['status']}`"
                + (", STATUS_PRIVILEGE_NOT_HELD)" if status == "0xC0000061" else
                   ", STATUS_ACCESS_DENIED)"))
        parts.append(f"{head} — " + " ".join(x[0].upper() + x[1:] for x in trace))
    a = "\n\n".join(parts) + f"\n\nWhy it matters: {p['lesson']}."
    hard = cid in ("deny-genwrite-blocks-read", "noncanonical-allow-first", "owner-rights-ace",
                   "partial-then-deny", "explicit-allow-beats-inherited-deny", "sacl-no-privilege")
    return WinCase(f"v3-win-access-{cid}", "access", cid, prompt, a, facts,
                   "advanced" if hard else "intermediate")


# ----------------------------------------------------------------------------------
# 2. SDDL decoding
# ----------------------------------------------------------------------------------

#: id -> (object type, where the SDDL came from, SDDL)
SDDL_PLAN: dict[str, tuple[str, str, str]] = {
    "svc-default": ("service", "sc.exe sdshow Spooler2",
                    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
                    "(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"),
    "svc-au-startstop": ("service", "sc.exe sdshow ReportSync",
                         "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
                         "(A;;CCLCSWRPWPLORC;;;AU)"),
    "svc-au-config": ("service", "sc.exe sdshow InventoryAgent",
                      "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCRPWPRC;;;AU)"
                      "(A;;CCLCSWRPWPDTLOCRRC;;;SY)"),
    "svc-iu-wdac": ("service", "sc.exe sdshow KioskHelper",
                    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRCWD;;;IU)"
                    "(A;;CCLCSWRPWPDTLOCRRC;;;SY)"),
    "svc-bu-owner": ("service", "sc.exe sdshow BackupBridge",
                     "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCRPWO;;;BU)"
                     "(A;;CCLCSWRPWPDTLOCRRC;;;SY)"),
    "svc-rp-start": ("service", "sc.exe sdshow PrintForwarder",
                     "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPLCLO;;;IU)"
                     "(A;;CCLCSWRPWPDTLOCRRC;;;SY)"),
    "file-protected": ("folder", "Get-Acl C:\\Apps\\Ledger | % Sddl",
                       "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)"
                       "(A;OICI;0x1200a9;;;BU)"),
    "file-inherited": ("file", "Get-Acl D:\\Shares\\Finance\\fy27.xlsx | % Sddl",
                       f"O:BAG:SYD:AI(A;ID;0x1301bf;;;{dsid(1210)})(A;ID;FA;;;BA)"
                       "(A;ID;FA;;;SY)"),
    "file-np": ("folder", "Get-Acl D:\\Shares\\Drop | % Sddl",
                "O:BAG:SYD:P(A;OICINP;0x1301bf;;;BU)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"),
    "file-services": ("folder", "Get-Acl C:\\ProgramData\\Collector | % Sddl",
                      "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;LS)"
                      "(A;OICI;0x1200a9;;;NS)(A;OICI;FA;;;BA)"),
    "sacl-audit": ("file", "Get-Acl -Audit D:\\Shares\\Finance\\fy27.xlsx | % Sddl",
                   "S:(AU;SAFA;0x10000;;;WD)(AU;FA;0x116;;;AU)"),
}

SERVICE_GLOSS = {
    "SERVICE_QUERY_CONFIG": "read its configuration", "SERVICE_CHANGE_CONFIG":
    "**change its configuration** (ChangeServiceConfig — including the program it runs and "
    "the account it runs as)", "SERVICE_QUERY_STATUS": "query its status",
    "SERVICE_ENUMERATE_DEPENDENTS": "list dependent services", "SERVICE_START": "**start** it",
    "SERVICE_STOP": "**stop** it", "SERVICE_PAUSE_CONTINUE": "pause/continue it",
    "SERVICE_INTERROGATE": "ask it to report status", "SERVICE_USER_DEFINED_CONTROL":
    "send it user-defined control codes", "READ_CONTROL": "read its security descriptor",
    "DELETE": "**delete** the service", "WRITE_DAC": "**rewrite its DACL**",
    "WRITE_OWNER": "**change its owner**"}
SDDL_TOKENS_ORDER = ["CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", "SD", "RC", "WD", "WO"]
ACE_FLAG_ORDER = ["OI", "CI", "NP", "IO", "ID", "SA", "FA"]
SID_ALIAS_SID = {"SY": "S-1-5-18", "BA": "S-1-5-32-544", "BU": "S-1-5-32-545",
                 "AU": "S-1-5-11", "IU": "S-1-5-4", "SU": "S-1-5-6", "WD": "S-1-1-0",
                 "CO": "S-1-3-0", "LS": "S-1-5-19", "NS": "S-1-5-20", "OW": "S-1-3-4"}
ALIAS_OF = {v: k for k, v in SID_ALIAS_SID.items()}


def _join(xs: list[str]) -> str:
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1] if xs else ""


def _service_rights(mask: int, L: dict[str, Any]) -> list[str]:
    names = [n for n, v in sorted(L["service_rights"].items(), key=lambda kv: kv[1])
             if mask & v]
    std = {"DELETE": DELETE, "READ_CONTROL": READ_CONTROL, "WRITE_DAC": WRITE_DAC,
           "WRITE_OWNER": WRITE_OWNER}
    return names + [n for n, v in std.items() if mask & v]


def _flags(fl: int, L: dict[str, Any]) -> list[str]:
    bits = {"OI": 0x1, "CI": 0x2, "NP": 0x4, "IO": 0x8, "ID": 0x10, "SA": 0x40, "FA": 0x80}
    return [t for t in ACE_FLAG_ORDER if fl & bits[t]]


def _trustee(sid: str, L: dict[str, Any]) -> str:
    alias = ALIAS_OF.get(sid)
    if alias:
        name, desc = SID_NAME.get(sid, sid), L["sid_aliases"][alias]
        extra = "" if desc.lower().split()[-1].rstrip("s") in name.lower() else f" ({desc.lower()})"
        return f"`{alias}` = {name}{extra}"
    if sid.startswith("S-1-5-21-"):  # a domain SID: the descriptor alone can't name it
        return (f"`{sid}` = a domain principal (RID {sid.rsplit('-', 1)[1]}, not a well-known "
                f"SID; resolve it in the directory to name it)")
    return f"`{sid}` = {SID_NAME.get(sid, 'a domain account')}"


def _sddl_case(cid: str, spec: tuple[str, str, str], L: dict[str, Any],
               rng: random.Random) -> WinCase:
    otype, src, sddl = spec
    parsed = L["parse"][cid]
    names = L["mask_names"]
    prompt = (f"`{src}` prints:\n```\n{sddl}\n```\n"
              + (_pick(rng, ["Decode it: who may start, stop or reconfigure this service — "
                             "and is anything here risky?",
                             "Translate each ACE. Which entries would you flag in a review?"])
                 if otype == "service" else
                 _pick(rng, ["Decode every part of this security descriptor.",
                             "What does each ACE grant, to whom, and where does it apply?"])))
    lines, risky = [], []
    ctl = parsed["control"]
    if otype != "service":
        flags = []
        if ctl & 0x1000:
            flags.append("`P` — protected: the DACL does **not** inherit from the parent")
        if ctl & 0x400:
            flags.append("`AI` — auto-inherited: its ACEs were propagated by the inheritance "
                         "model")
        if flags:
            lines.append("Control flags: " + "; ".join(flags) + ".")
    acl = parsed["dacl"] or parsed["sacl"]
    ace_rights = re.findall(r"\((?:A|D|AU);[A-Z]*;([A-Z0-9x]+);", sddl)
    for i, (typ, fl, mask, sid) in enumerate(acl, 1):
        kind = {0: "Allow", 1: "Deny", 2: "Audit"}[typ]
        fls = _flags(fl, L)
        if otype == "service":
            rights = _service_rights(mask, L)
            what = ", ".join(SERVICE_GLOSS[r] for r in rights)
            toks = ace_rights[i - 1]
            lines.append(f"{i}. {kind} {_trustee(sid, L)} — `{toks}`: {what}.")
            alias = ALIAS_OF.get(sid)
            if alias not in ("SY", "BA"):
                hot = [r for r in rights if r in ("SERVICE_CHANGE_CONFIG", "WRITE_DAC",
                                                  "WRITE_OWNER", "DELETE")]
                if hot:
                    risky.append((alias, hot))
        else:
            kids = [x for x, f in (("subfolders", "CI"), ("files", "OI")) if f in fls]
            if "NP" in fls and kids:
                kids = [f"its direct {_join(kids)} only (`NP`)"]
            where = ([] if "IO" in fls else [f"this {otype}"]) + kids
            if "IO" in fls:
                where[-1] += " — not the folder itself (`IO`)"
            audit = ""
            if typ == 2:
                audit = (" — audits " + " and ".join(
                    x for x, f in (("successful", "SA"), ("failed", "FA")) if f in fls)
                    + " attempts")
            inh = "; inherited (`ID`)" if "ID" in fls else ""
            lines.append(f"{i}. {kind} {_trustee(sid, L)}: {_rights(mask, names)}{audit}"
                         f"{'; flags ' + ''.join(fls) if [x for x in fls if x not in ('SA', 'FA')] else ''}"
                         f" → applies to {_join(where) or 'this ' + otype}{inh}.")
    lesson = {
        "svc-default": "Only Administrators can change or delete the service — SYSTEM's ACE "
                       "has neither `DC` nor `SD`, only start, stop and query rights; "
                       "interactive users and services may query it but not even start or "
                       "stop it. Note `RP`/`WP` mean SERVICE_START/SERVICE_STOP here — SDDL "
                       "tokens are bit names whose meaning depends on the object type",
        "svc-au-startstop": "Any signed-in account can start and stop this service — an "
                            "availability concern, not a takeover: `AU` lacks `DC`, `WD`, `WO`",
        "svc-au-config": "**High risk:** `DC` on a service is SERVICE_CHANGE_CONFIG, so every "
                         "authenticated user can change what the service runs and as whom — "
                         "treat it as giving away the service's account. Remove `DC` from the "
                         "`AU` ACE",
        "svc-iu-wdac": "**High risk:** `WD` (WRITE_DAC) lets interactive users rewrite the "
                       "service's DACL and then grant themselves any right on it",
        "svc-bu-owner": "**High risk:** `WO` (WRITE_OWNER) lets Users make themselves owner, "
                        "and an owner implicitly gets WRITE_DAC — full control in two steps",
        "svc-rp-start": "On a service `RP` is SERVICE_START (0x10), not \"read property\" as on "
                        "a directory object: interactive users can start it and query status, "
                        "nothing more",
        "file-protected": "The folder ignores its parent's permissions (`P`). The CREATOR "
                          "OWNER ACE is inherit-only: it grants nothing here, but whoever "
                          "creates a file or subfolder becomes, through it, full controller of "
                          "that new item",
        "file-inherited": "Every ACE is inherited, so nothing was set on the file itself — to "
                          "change access, edit the parent folder (or break inheritance)",
        "file-np": "`NP` stops propagation after one level: Users' Modify reaches the folder's "
                   "direct children but not anything deeper",
        "file-services": "The two service accounts get different rights: Local Service can "
                         "modify, Network Service can only read and execute",
        "sacl-audit": "This is a SACL (`S:`), not a DACL: it grants nothing, it decides what "
                      "is logged. Reading or changing it requires SeSecurityPrivilege",
    }[cid]
    a = "\n".join(lines) + f"\n\n{lesson}."
    return WinCase(f"v3-win-sddl-{cid}", "sddl", cid, prompt, a,
                   {"aces": acl, "risky": risky, "control": ctl},
                   "advanced" if cid in ("svc-au-config", "svc-iu-wdac", "svc-bu-owner",
                                         "file-protected", "file-np") else "intermediate")


# ----------------------------------------------------------------------------------
# 3. access masks
# ----------------------------------------------------------------------------------

#: id -> (enum, mask, where it was seen, lesson)
MASK_PLAN: dict[str, tuple[str, int, str, str]] = {
    "modify": ("file", MODIFY, "an ACE for `CORP\\Finance` on a share folder",
               "Modify lets the holder read, write, execute and delete, but not change "
               "permissions or take ownership"),
    "read-execute": ("file", READ_EXECUTE, "an ACE for `BUILTIN\\Users` on `C:\\Apps`",
                     "read and execute is read plus traverse/execute — no write bits at all"),
    "generic-write": ("file", FILE_GENERIC_WRITE, "a deny ACE someone added for "
                      "`CORP\\Contractors`",
                      "FILE_GENERIC_WRITE carries ReadPermissions and Synchronize with it, so "
                      "denying this mask also breaks ordinary reads; deny `0x116` instead"),
    "generic-execute": ("file", 0x1200A0, "an ACE for `NT AUTHORITY\\SERVICE` on a tools "
                        "folder",
                        "FILE_GENERIC_EXECUTE includes no FILE_READ_DATA (0x1): it is not a "
                        "read grant"),
    "dangerous-trio": ("file", 0xD0000, "an ACE for `CORP\\Helpdesk` on `D:\\Shares\\HR`",
                       "Two of these hand over control of the object — ChangePermissions "
                       "(grant itself anything) and TakeOwnership (become owner, and so get "
                       "WRITE_DAC) — and Delete lets the holder remove it. Flag this ACE"),
    "change-perms-only": ("file", WRITE_DAC, "an ACE for `CORP\\Contractors` on a project "
                          "folder",
                          "WRITE_DAC alone is effectively full control — the holder can rewrite "
                          "the DACL to grant itself every other right"),
    "full-vs-modify": ("file", FILE_ALL, "an ACE for `CORP\\Payroll-Admins`",
                       "Full control is Modify plus WRITE_DAC, WRITE_OWNER and "
                       "FILE_DELETE_CHILD (0xc0040)"),
    "reg-read": ("registry", 0x20019, "an ACE for `BUILTIN\\Users` on a registry key",
                 "this is KEY_READ — SDDL writes it `KR`"),
    "reg-full": ("registry", 0xF003F, "an ACE for `CORP\\Helpdesk` on "
                 "`HKLM\\SOFTWARE\\Vendor\\Agent`",
                 "this is KEY_ALL_ACCESS (SDDL `KA`), including WRITE_DAC and WRITE_OWNER — "
                 "full control of the key, so Helpdesk can rewrite its permissions"),
}
FILE_BITS = ["FILE_READ_DATA", "FILE_WRITE_DATA", "FILE_APPEND_DATA", "FILE_READ_EA",
             "FILE_WRITE_EA", "FILE_EXECUTE", "FILE_DELETE_CHILD", "FILE_READ_ATTRIBUTES",
             "FILE_WRITE_ATTRIBUTES", "DELETE", "READ_CONTROL", "WRITE_DAC", "WRITE_OWNER",
             "SYNCHRONIZE"]
REG_BITS = ["KEY_QUERY_VALUE", "KEY_SET_VALUE", "KEY_CREATE_SUB_KEY", "KEY_ENUMERATE_SUB_KEYS",
            "KEY_NOTIFY", "KEY_CREATE_LINK", "DELETE", "READ_CONTROL", "WRITE_DAC",
            "WRITE_OWNER"]


def _mask_case(cid: str, spec: tuple[str, int, str, str], L: dict[str, Any],
               rng: random.Random) -> WinCase:
    enum, mask, seen, lesson = spec
    bits = [b for b in (FILE_BITS if enum == "file" else REG_BITS)
            if L["file_rights"].get(b, L["registry_rights"].get(b, 0)) & mask]
    vals = {**L["file_rights"], **L["registry_rights"]}
    shown = L["mask_names"][str(mask)] if enum == "file" else L["registry_names"][str(mask)]
    prompt = (f"A security descriptor dump shows access mask `0x{mask:x}` ({mask}) in {seen}. "
              + _pick(rng, ["Which rights is that, and how would `Get-Acl` show it?",
                            "Decode the mask and say what it lets the trustee do."]))
    tool = "FileSystemRights" if enum == "file" else "RegistryRights"
    a = (f"`Get-Acl` shows **`{shown}`** (the .NET `{tool}` flags). Bit by bit: "
         + ", ".join(f"{b} (0x{vals[b]:x})" for b in bits) + f".\n\n{lesson[0].upper()}"
         f"{lesson[1:]}.")
    return WinCase(f"v3-win-mask-{cid}", "mask", cid, prompt, a,
                   {"bits": bits, "shown": shown, "mask": mask},
                   "advanced" if cid in ("generic-write", "dangerous-trio",
                                         "change-perms-only") else "intermediate")


# ----------------------------------------------------------------------------------
# 4. icacls inheritance codes
# ----------------------------------------------------------------------------------

#: id -> (path, icacls line, path kind)
ICACLS_PLAN: dict[str, tuple[str, str, str]] = {
    "oici-modify": ("D:\\Shares\\Finance", "CORP\\Finance:(OI)(CI)(M)", "folder"),
    "creator-owner": ("D:\\Shares\\Finance", "CREATOR OWNER:(OI)(CI)(IO)(F)", "folder"),
    "ci-only": ("D:\\Shares\\Reports", "CORP\\Auditors:(CI)(RX)", "folder"),
    "oi-io-files": ("D:\\Shares\\Reports", "BUILTIN\\Users:(OI)(IO)(R)", "folder"),
    "np-one-level": ("D:\\Shares\\Drop", "CORP\\Contractors:(OI)(CI)(NP)(W)", "folder"),
    "inherited-file": ("D:\\Shares\\Finance\\fy27.xlsx", "BUILTIN\\Users:(I)(RX)", "file"),
    "inherited-folder": ("D:\\Shares\\Finance\\2027", "NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)",
                         "folder"),
}


def parse_icacls(line: str) -> tuple[str, list[str], str]:
    who, _, rest = line.rpartition(":")
    codes = [c.strip("()") for c in rest.replace(")(", ") (").split()]
    return who, codes[:-1], codes[-1]


def _icacls_case(cid: str, spec: tuple[str, str, str], L: dict[str, Any],
                 rng: random.Random) -> WinCase:
    path, line, kind = spec
    who, flags, right = parse_icacls(line)
    inh = L["icacls_inheritance"]
    applies = []
    if "IO" not in flags:
        applies.append(f"this {kind}")
    if "CI" in flags:
        applies.append("subfolders" + (" directly inside it only" if "NP" in flags else
                                       " at every depth"))
    if "OI" in flags:
        applies.append("files" + (" directly inside it only" if "NP" in flags else
                                  " at every depth"))
    prompt = (f"`icacls \"{path}\"` includes the line:\n```\n{path} {line}\n```\n"
              + _pick(rng, ["What does it grant, and to which objects does it apply?",
                            "Decode the codes: rights, scope, and where it came from."]))
    codes = "; ".join(f"`({c})` — {inh[c].split('. ')[0].lower()}" for c in flags)
    a = (f"**`{who}` gets {L['icacls_rights'][right]} (`{right}`)**, applying to "
         f"{_join(applies)}." + (f" Codes: {codes}." if codes else "")
         + {"oici-modify": " Set explicitly here (no `(I)`), and inherited by everything below.",
            "creator-owner": " It grants nothing on the folder itself: whoever creates an item "
                             "inside gets full control of that item, as its creator.",
            "ci-only": " Without `(OI)` the files in the folder don't get it — Auditors can "
                       "browse the tree but not open the reports through this ACE.",
            "oi-io-files": " The folder and its subfolders get nothing from it; the files do.",
            "np-one-level": " Anything two or more levels down doesn't inherit it.",
            "inherited-file": " `(I)` means it came from the parent folder: change it there, or "
                              "turn off inheritance on the file.",
            "inherited-folder": " Inherited from the parent, and it keeps propagating to "
                                "everything below."}[cid])
    return WinCase(f"v3-win-icacls-{cid}", "icacls", cid, prompt, a,
                   {"who": who, "flags": flags, "right": right, "applies": applies})


# ----------------------------------------------------------------------------------
# 5. privileges
# ----------------------------------------------------------------------------------

PRIV_TABLE = """Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled"""

PRIV_PLAN = ["disabled-means-held", "traverse", "debug-right", "load-driver", "security-right",
             "takeown-two-steps", "sacl-with-privilege", "user-rights-map"]


def _priv_case(cid: str, L: dict[str, Any], rng: random.Random) -> WinCase:
    P = L["privileges"]

    def d(name: str) -> str:
        return str(P[name]["description"]).rstrip(".")

    def ur(name: str) -> str:
        return str(P[name]["user_right"]).split(".")[0]

    facts: dict[str, Any] = {}
    if cid == "disabled-means-held":
        prompt = (f"`whoami /priv` for `CORP\\bob` prints:\n```\n{PRIV_TABLE}\n```\nbob "
                  "concludes the account can't shut the machine down because the privilege is "
                  "Disabled. Is that right?")
        a = ("**No — the token holds SeShutdownPrivilege; Disabled only means it isn't on "
             "right now.** When a privileged operation is attempted, Windows checks that the "
             "token *holds* the privilege and then that it is *enabled*; most privileges are "
             "disabled by default, and a program that needs one enables it in its own token "
             "first (AdjustTokenPrivileges) — `shutdown.exe` does exactly that. A privilege "
             "that is **not listed** can't be enabled at all. SeShutdownPrivilege: "
             f"\"{d('SeShutdownPrivilege')}\".")
        facts = {"held": ["SeShutdownPrivilege"], "enabled": ["SeChangeNotifyPrivilege"]}
    elif cid == "traverse":
        prompt = ("`CORP\\bob` has no permissions at all on `D:\\Shares\\Legal`, but "
                  "`D:\\Shares\\Legal\\contracts\\nda-template.docx` grants `BUILTIN\\Users` "
                  "Read. bob's `whoami /priv` shows `SeChangeNotifyPrivilege  Bypass traverse "
                  "checking  Enabled`. Can bob open the document by its full path? List the "
                  "folder?")
        a = ("**bob can open the file by its full path, but can't list the folder.** "
             f"SeChangeNotifyPrivilege (\"{ur('SeChangeNotifyPrivilege')}\") causes the system "
             "to skip all traversal access checks and is enabled by default for all users, so "
             "the folders on the way don't need to grant bob anything; only the file's own "
             "DACL is checked. Listing `Legal` is a read of that folder, which its DACL "
             "doesn't allow — so the path has to be known.")
    elif cid == "debug-right":
        prompt = ("A GPO's User Rights Assignment shows: `Debug programs: Administrators, "
                  "CORP\\Helpdesk`. Which privilege is that, and why would you question it?")
        a = (f"**SeDebugPrivilege** — \"{d('SeDebugPrivilege')}\". Whoever holds it can open "
             "any *ordinary* process, including those running as SYSTEM, regardless of the "
             "process's DACL — so Helpdesk members can read and alter the memory of almost "
             "everything on the machine. The exception is *protected* processes: Windows "
             "refuses rights such as PROCESS_VM_READ, PROCESS_VM_WRITE and PROCESS_ALL_ACCESS "
             "to them from any unprotected process, debug privilege or not, which is how "
             "protected anti-malware services resist tampering. Developers debugging their own "
             "processes don't need it; keep the right to Administrators unless there's a "
             "documented need.")
    elif cid == "load-driver":
        prompt = ("Policy grants `Load and unload device drivers` to `CORP\\PrintOps`. Which "
                  "privilege, and how much power is that?")
        a = (f"**SeLoadDriverPrivilege** — \"{d('SeLoadDriverPrivilege')}\". A driver runs in "
             "the kernel, beneath every access check, so loading one is as powerful as "
             "SYSTEM — treat the group as administrators of those machines, or remove the "
             "right and have admins install print drivers.")
    elif cid == "security-right":
        prompt = ("Which privilege does the user right `Manage auditing and security log` "
                  "give, and what can its holders do?")
        a = (f"**SeSecurityPrivilege** — \"{d('SeSecurityPrivilege')}\". It is the only way to "
             "get ACCESS_SYSTEM_SECURITY: viewing and changing objects' SACLs (what gets "
             "audited) and managing the Security event log. Holders can therefore turn "
             "auditing off — give it only to the people who run auditing.")
    elif cid == "takeown-two-steps":
        r1 = L["access"]["takeown-privilege/take-owner"]
        r2 = L["access"]["takeown-then-dac/change-perms"]
        prompt = ("`CORP\\lee` holds `SeTakeOwnershipPrivilege`. The file "
                  "`D:\\Shares\\Archive\\2019\\orphaned.vhdx` (owner `BUILTIN\\Administrators`) "
                  "grants only SYSTEM and Administrators. lee takes ownership. Can lee now "
                  "change the file's permissions — and read it before doing so?")
        ok = r1["granted"] is not None and r2["granted"] is not None
        a = (f"**{'Yes' if ok else 'No'}, in two steps.** Step 1: the privilege grants "
             f"WRITE_OWNER without any ACE, so making lee the owner succeeds — "
             f"\"{d('SeTakeOwnershipPrivilege').split('. ')[0]}\". Step 2: the new owner "
             "implicitly gets WRITE_DAC and READ_CONTROL, so lee can rewrite the DACL and then "
             "grant lee read. Before that, a read was denied: the privilege gives WRITE_OWNER "
             "and nothing else. The owner field now names lee, which is how such takeovers "
             "show up in a review.")
        facts = {"steps": [r1, r2]}
    elif cid == "sacl-with-privilege":
        r0 = L["access"]["sacl-no-privilege/sacl"]
        r1 = L["access"]["sacl-with-privilege/sacl"]
        prompt = ("`CORP\\priya` (Auditors, full control on the file through its DACL) can't "
                  "open the audit settings of `D:\\Shares\\Finance\\q3-forecast.xlsx`: the "
                  "call fails with `0xC0000061`. After an admin grants priya `Manage auditing "
                  "and security log`, it works. Why?")
        a = (f"**`0xC0000061` is STATUS_PRIVILEGE_NOT_HELD:** reading or changing the SACL "
             "needs ACCESS_SYSTEM_SECURITY, which no DACL can grant — only "
             "SeSecurityPrivilege, the privilege behind \"Manage auditing and security log\". "
             f"Without it the check failed ({r0['status']}); with it, the same request "
             f"returned granted access 0x{(r1['granted'] or 0):x}. Full control in the DACL "
             "was never the issue.")
        facts = {"before": r0, "after": r1}
    else:  # user-rights-map
        names = ["SeShutdownPrivilege", "SeChangeNotifyPrivilege", "SeTakeOwnershipPrivilege",
                 "SeSecurityPrivilege", "SeLoadDriverPrivilege", "SeDebugPrivilege"]
        order = names[:]
        rng.shuffle(order)
        prompt = ("Map these Group Policy user rights to the privilege constants `whoami "
                  "/priv` shows: " + "; ".join(f"\"{ur(n)}\"" for n in order) + ".")
        a = "\n".join(f"- \"{ur(n)}\" → **{n}**" for n in order) + (
            "\n\nThe GPO name is the user right; the constant is the privilege in the token.")
    return WinCase(f"v3-win-priv-{cid}", "privilege", cid, prompt, a, facts,
                   "advanced" if cid in ("takeown-two-steps", "sacl-with-privilege",
                                         "traverse") else "intermediate")


# ----------------------------------------------------------------------------------

def all_masks() -> dict[str, list[int]]:
    file_masks = {m for p in ACCESS_PLAN.values() for _, _, m, _ in (p["dacl"] or [])}
    file_masks |= {m for e, m, _, _ in MASK_PLAN.values() if e == "file"}
    file_masks |= {0x1301BF, 0x1200A9, FILE_ALL, 0x10000, 0x116}
    return {"file": sorted(file_masks),
            "registry": sorted(m for e, m, _, _ in MASK_PLAN.values() if e == "registry")}


def samba_specs() -> dict[str, Any]:
    return {"domain": DOMAIN, "access": access_specs(),
            "parse": [{"id": k, "sddl": v[2]} for k, v in SDDL_PLAN.items()],
            "render": all_masks()["file"]}


def generate(ledger: dict[str, Any]) -> list[WinCase]:
    cases: list[WinCase] = []
    for cid, p in ACCESS_PLAN.items():
        cases.append(_access_case(cid, p, ledger, random.Random(f"win-access-{cid}")))
    for cid, s in SDDL_PLAN.items():
        cases.append(_sddl_case(cid, s, ledger, random.Random(f"win-sddl-{cid}")))
    for cid, m in MASK_PLAN.items():
        cases.append(_mask_case(cid, m, ledger, random.Random(f"win-mask-{cid}")))
    for cid, i in ICACLS_PLAN.items():
        cases.append(_icacls_case(cid, i, ledger, random.Random(f"win-icacls-{cid}")))
    for cid in PRIV_PLAN:
        cases.append(_priv_case(cid, ledger, random.Random(f"win-priv-{cid}")))
    return cases
