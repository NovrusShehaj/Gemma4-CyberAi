#!/usr/bin/env python
"""Build the verification ledger for the sft_v0.3 windows_security family.

    python scripts/build_windows_ledger.py [--pwsh PATH] [--samba-python PATH]

Needs network access to raw.githubusercontent.com, Samba's Python bindings for the system
Python (`apt install python3-samba`), and PowerShell 7 (`pwsh`). Writes
data/knowledge/windows_ledger.json.

Three kinds of evidence:

1. First-party documentation (MicrosoftDocs repositories): SDDL rights tokens, ACE flags and
   types, control flags and SID aliases; service access rights; privilege constants with
   their user-right names; how a DACL is evaluated and the preferred ACE order; null vs
   empty DACLs; OWNER RIGHTS; icacls codes. Numeric values come from the SDK headers as
   shipped by Wine, cross-checked against Samba's own SDDL tables.
2. Samba (`scripts/windows_acl_runner.py`): every access-check scenario is decided by
   Samba's `access_check`, and every SDDL string is parsed by Samba.
3. PowerShell 7: the `FileSystemRights` / `RegistryRights` names `Get-Acl` prints.

`checks` also requires the walk the answers narrate (`windows_scenarios.walk`) to agree with
Samba on every scenario; the builder refuses the ledger if any check fails.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import windows_scenarios as ws  # noqa: E402

OUT = ROOT / "data/knowledge/windows_ledger.json"
RUNNER = ROOT / "scripts/windows_acl_runner.py"
RAW = "https://raw.githubusercontent.com"
MS = f"{RAW}/MicrosoftDocs/win32/docs/desktop-src"
WSD = f"{RAW}/MicrosoftDocs/windowsserverdocs/main/WindowsServerDocs"
URLS = {
    "ace_strings": f"{MS}/SecAuthZ/ace-strings.md",
    "sd_format": f"{MS}/SecAuthZ/security-descriptor-string-format.md",
    "sid_strings": f"{MS}/SecAuthZ/sid-strings.md",
    "service_rights": f"{MS}/Services/service-security-and-access-rights.md",
    "privilege_constants": f"{MS}/SecAuthZ/privilege-constants.md",
    "privileges": f"{MS}/SecAuthZ/privileges.md",
    "enabling_privileges": f"{MS}/SecAuthZ/enabling-and-disabling-privileges-in-c--.md",
    "dacl_eval": f"{MS}/SecAuthZ/how-dacls-control-access-to-an-object.md",
    "ace_order": f"{MS}/SecAuthZ/order-of-aces-in-a-dacl.md",
    "null_dacl": f"{MS}/SecAuthZ/null-dacls-and-empty-dacls.md",
    "process_rights": f"{MS}/ProcThread/process-security-and-access-rights.md",
    "antimalware_services": f"{MS}/Services/protecting-anti-malware-services-.md",
    "understand_sids": f"{WSD}/identity/ad-ds/manage/understand-security-identifiers.md",
    "icacls": f"{WSD}/administration/windows-commands/icacls.md",
    "change_service_config": f"{RAW}/MicrosoftDocs/sdk-api/docs/sdk-api-src/content/winsvc/"
                             "nf-winsvc-changeserviceconfigw.md",
    "wine_winnt": f"{RAW}/wine-mirror/wine/master/include/winnt.h",
    "wine_winsvc": f"{RAW}/wine-mirror/wine/master/include/winsvc.h",
    "wine_iads": f"{RAW}/wine-mirror/wine/master/include/iads.idl",
    "samba_sddl": f"{RAW}/samba-team/samba/master/libcli/security/sddl.c",
    "samba_security_idl": f"{RAW}/samba-team/samba/master/librpc/idl/security.idl",
    "samba_security_h": f"{RAW}/samba-team/samba/master/libcli/security/security.h",
}


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
        return str(r.read().decode("utf-8", "replace"))


def unesc(s: str) -> str:
    return re.sub(r"<[^>]+>", " ", s).replace("\\_", "_").replace("**", "").strip()


def flat(md: str) -> str:
    return re.sub(r"\s+", " ", unesc(md))


def table_rows(md: str) -> list[list[str]]:
    return [[unesc(c) for c in ln.strip().strip("|").split("|")] for ln in md.splitlines()
            if ln.startswith("|") and not re.match(r"^\|[\s:-]+\|", ln)]


def c_values(text: str) -> dict[str, int]:
    """Evaluate `#define NAME expr` for integer expressions over |, &, ~, parentheses,
    hex/decimal literals and earlier names (enough for the SDK's access-right macros)."""
    joined = re.sub(r"\\\n", " ", text)
    raw = {m.group(1): re.sub(r"/\*.*?\*/", "", m.group(2)).strip()
           for m in re.finditer(r"^#define\s+(\w+)\s+(.+)$", joined, re.M)}
    vals: dict[str, int] = {}

    def ev(name: str, depth: int = 0) -> int | None:
        if name in vals:
            return vals[name]
        if depth > 20 or name not in raw:
            return None
        expr = re.sub(r"(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b", r"\1",
                      raw[name].replace("__MSABI_LONG", "").replace("(DWORD)", ""))
        toks: list[str] = re.findall(r"0x[0-9A-Fa-f]+|\d+|\w+|[|&~()]|\S", expr)
        pos = 0

        def peek() -> str | None:
            return toks[pos] if pos < len(toks) else None

        def take() -> str:
            nonlocal pos
            pos += 1
            return toks[pos - 1]

        def atom() -> int | None:
            t = take()
            if t == "~":
                v = atom()
                return None if v is None else ~v & 0xFFFFFFFF
            if t == "(":
                v = orexpr()
                if take() != ")":
                    return None
                return v
            if re.fullmatch(r"0x[0-9A-Fa-f]+", t):
                return int(t, 16)
            if t.isdigit():
                return int(t)
            if re.fullmatch(r"\w+", t):
                return ev(t, depth + 1)
            return None

        def andexpr() -> int | None:
            v = atom()
            while v is not None and peek() == "&":
                take()
                w = atom()
                v = None if w is None else v & w
            return v

        def orexpr() -> int | None:
            v = andexpr()
            while v is not None and peek() == "|":
                take()
                w = andexpr()
                v = None if w is None else v | w
            return v

        try:
            result = orexpr()
        except IndexError:
            return None
        if result is None or pos != len(toks):
            return None
        vals[name] = result
        return result

    for name in list(raw):
        ev(name)
    return vals


def find_samba_python(given: str | None) -> str:
    for cand in ([given] if given else []) + ["python3", "python3.12", "python3.11"]:
        exe = shutil.which(cand)
        if exe is None:  # not installed: try the next candidate
            continue
        ok = subprocess.run([exe, "-I", "-c", "import samba.security"],  # noqa: S603
                            capture_output=True, check=False)
        if ok.returncode == 0:
            return exe
    raise SystemExit("no Python with Samba bindings found (apt install python3-samba)")


def run_pwsh(pwsh: str, file_masks: list[int], reg_masks: list[int]) -> dict[str, Any]:
    ps = ("$f=@{}; foreach($m in @(" + ",".join(map(str, file_masks)) + ")){ $f[\"$m\"]="
          "([System.Security.AccessControl.FileSystemRights]$m).ToString() }; $r=@{}; "
          "foreach($m in @(" + ",".join(map(str, reg_masks)) + ")){ $r[\"$m\"]="
          "([System.Security.AccessControl.RegistryRights]$m).ToString() }; "
          "@{file=$f; registry=$r; version=$PSVersionTable.PSVersion.ToString()} | "
          "ConvertTo-Json -Compress")
    p = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", ps],  # noqa: S603
                       capture_output=True, text=True, check=True, timeout=120)
    out: dict[str, Any] = json.loads(p.stdout)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pwsh", default=shutil.which("pwsh") or "pwsh")
    ap.add_argument("--samba-python")
    args = ap.parse_args()
    src = {k: fetch(u) for k, u in URLS.items()}
    checks: dict[str, bool] = {}

    # --- documentation ---------------------------------------------------------------
    winnt, winsvc = c_values(src["wine_winnt"]), c_values(src["wine_winsvc"])
    iads = {m.group(1): int(m.group(2), 16)
            for m in re.finditer(r"(ADS_RIGHT_\w+)\s*=\s*(0x[0-9A-Fa-f]+)", src["wine_iads"])}
    values = {**winnt, **winsvc, **iads}
    rights, ace_flags, ace_types = {}, {}, {}
    for row in table_rows(src["ace_strings"]):
        if len(row) >= 3 and re.fullmatch(r'"[A-Z]{1,2}"', row[0]):
            tok, const = row[0].strip('"'), row[2].split()[0]
            if const.endswith("_ACE_TYPE"):
                ace_types[tok] = const
            elif const.endswith(("_ACE_FLAG", "_ACE")):
                ace_flags[tok] = const
            elif const == "FILE_GENERIC_ALL" and "FILE_ALL_ACCESS" in values:
                # Microsoft names FA "FILE_GENERIC_ALL"; Samba's security.h defines it as
                # 0x1F01FF, which is the SDK's FILE_ALL_ACCESS (checked below)
                rights[tok] = {"constant": const, "value": values["FILE_ALL_ACCESS"]}
            elif const in values:
                rights[tok] = {"constant": const, "value": values[const]}
    checks["sddl_rights"] = {"CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", "SD", "RC",
                             "WD", "WO", "GA", "FA", "FR", "FW", "FX", "KR", "KA"} <= set(rights)
    checks["sddl_ace_flags"] = {"OI", "CI", "IO", "NP", "ID", "SA", "FA"} <= set(ace_flags)
    checks["sddl_ace_types"] = {"A", "D", "AU"} <= set(ace_types)
    checks["fa_is_file_all_access"] = bool(re.search(
        r"/\* This maps to 0x1F01FF \*/\s*#define FILE_GENERIC_ALL", src["samba_security_h"]))
    sv = {m.group(1): int(m.group(2), 16) for m in re.finditer(
        r"const int (\w+)\s*=\s*(0x[0-9A-Fa-f]+);", src["samba_security_idl"])}
    sv.update({"FILE_GENERIC_ALL": 0x1F01FF, "FILE_GENERIC_READ": 0x120089,
               "FILE_GENERIC_WRITE": 0x120116, "FILE_GENERIC_EXECUTE": 0x1200A0})
    samba_tok = dict(re.findall(r'\{\s*"([A-Z]{2})",\s*(\w+)\s*\}', src["samba_sddl"]))
    agree = {t: sv.get(samba_tok.get(t, "")) == r["value"] for t, r in rights.items()
             if t in samba_tok and samba_tok[t] in sv}
    checks["rights_agree_with_samba"] = len(agree) >= 15 and all(agree.values())
    sd_flags = {row[0].strip('"'): " ".join(row[1:]) for row in table_rows(src["sd_format"])
                if len(row) >= 2 and re.fullmatch(r'"(P|AI|AR|NO_ACCESS_CONTROL)"', row[0])}
    checks["sd_flags"] = {"P", "AI"} <= set(sd_flags) and \
        "The ACL is null" in sd_flags.get("NO_ACCESS_CONTROL", "")
    sids = {row[0].strip('"'): row[2].split(".")[0] for row in table_rows(src["sid_strings"])
            if len(row) >= 3 and re.fullmatch(r'"[A-Z]{2}"', row[0])}
    checks["sid_aliases"] = set(ws.SID_ALIAS_SID) <= set(sids)

    svc_rows = {}
    for row in table_rows(src["service_rights"]):
        m = re.match(r"(SERVICE_\w+)\s*\((0x[0-9A-Fa-f]+)\)", row[0])
        if m and m.group(1) != "SERVICE_ALL_ACCESS":
            svc_rows[m.group(1)] = (int(m.group(2), 16), row[1])
    svc_rights = {n: v for n, (v, _) in svc_rows.items()}
    checks["service_rights"] = len(svc_rights) == 9 and \
        all(winsvc.get(n) == v for n, v in svc_rights.items())
    checks["service_change_config_is_changeserviceconfig"] = \
        "ChangeServiceConfig" in svc_rows["SERVICE_CHANGE_CONFIG"][1]
    checks["changeserviceconfig_sets_binary_and_account"] = \
        "lpBinaryPathName" in src["change_service_config"] and \
        "lpServiceStartName" in src["change_service_config"]
    file_rights = {n: winnt[n] for n in ws.FILE_BITS + ["ACCESS_SYSTEM_SECURITY",
                                                        "FILE_GENERIC_READ", "FILE_GENERIC_WRITE",
                                                        "FILE_GENERIC_EXECUTE", "FILE_ALL_ACCESS"]
                   if n in winnt}
    checks["file_rights"] = set(ws.FILE_BITS) <= set(file_rights) and \
        file_rights["FILE_GENERIC_READ"] == ws.FILE_GENERIC_READ and \
        file_rights["FILE_GENERIC_WRITE"] == ws.FILE_GENERIC_WRITE and \
        file_rights["FILE_ALL_ACCESS"] == ws.FILE_ALL and \
        file_rights["ACCESS_SYSTEM_SECURITY"] == ws.ACCESS_SYSTEM_SECURITY
    reg_rights = {n: winnt[n] for n in ws.REG_BITS + ["KEY_READ", "KEY_ALL_ACCESS"] if n in winnt}
    checks["registry_rights"] = set(ws.REG_BITS) <= set(reg_rights) and \
        rights["KR"]["value"] == reg_rights["KEY_READ"] == 0x20019 and \
        rights["KA"]["value"] == reg_rights["KEY_ALL_ACCESS"] == 0xF003F

    privs = {}
    for row in table_rows(src["privilege_constants"]):
        mm = re.search(r'TEXT\("(Se\w+)"\)', row[0]) if row else None
        if mm and len(row) >= 2:
            ur = re.search(r"User Right:\s*(.+?)\.?\s*$", row[1])
            privs[mm.group(1)] = {"description": re.sub(r"\s*User Right:.*$", "", row[1]).strip(),
                                  "user_right": ur.group(1).strip() if ur else None}
    need = ["SeShutdownPrivilege", "SeChangeNotifyPrivilege", "SeTakeOwnershipPrivilege",
            "SeSecurityPrivilege", "SeLoadDriverPrivilege", "SeDebugPrivilege"]
    checks["privileges"] = all(privs.get(n, {}).get("user_right") for n in need)
    pv = flat(src["privileges"])
    checks["privilege_held_and_enabled"] = "checks whether the privileges are enabled" in pv \
        and "Most privileges are disabled by default" in pv
    checks["adjust_token_privileges"] = "AdjustTokenPrivileges" in src["enabling_privileges"]
    cn = str(privs["SeChangeNotifyPrivilege"]["description"])
    checks["change_notify_skips_traverse"] = "skip all traversal access checks" in cn and \
        "enabled by default for all users" in cn
    checks["debug_ignores_process_dacl"] = "ignoring the DACL for the process" in \
        str(privs["SeDebugPrivilege"]["description"])
    pr = flat(src["process_rights"])
    denied = pr.split("not allowed from a process to a protected process", 2)
    checks["protected_processes_refuse_memory_access"] = \
        "The system restricts access to protected processes" in pr and len(denied) == 3 and \
        all(r in denied[2][:600] for r in ("PROCESS_ALL_ACCESS", "PROCESS_VM_READ",
                                           "PROCESS_VM_WRITE"))
    checks["antimalware_protected_from_admin"] = "protects these processes from code " \
        "injection and other attacks from admin processes" in flat(src["antimalware_services"])

    dacl = flat(src["dacl_eval"])
    checks["dacl_sequence"] = "The system examines each ACE in sequence until one of the " \
                              "following events occurs" in dacl
    checks["dacl_deny_rule"] = "access-denied ACE explicitly denies any of the requested" in dacl
    order = flat(src["ace_order"])
    checks["ace_order"] = "All explicit ACEs are placed in a group before any inherited ACEs" \
        in order and "access-denied ACEs are placed before access-allowed ACEs" in order
    nd = flat(src["null_dacl"])
    checks["null_vs_empty_dacl"] = "A null DACL grants full access to any user that requests " \
        "it" in nd and "An empty DACL grants no access to the object" in nd
    checks["owner_rights_doc"] = "the system ignores the implicit READ_CONTROL and WRITE_DAC " \
        "standard access rights for the object owner" in flat(src["understand_sids"])
    icacls_text = src["icacls"]
    simple = dict(re.findall(r"^\s*- \*\*([A-Z]{1,2})\*\* - (.+)$", icacls_text, re.M))
    inherit = {k: v.strip() for k, v in re.findall(r"^\s*- \*\*\((OI|CI|IO|NP|I)\)\*\* - (.+)$",
                                                   icacls_text, re.M)}
    checks["icacls_codes"] = {"F", "M", "RX", "R", "W"} <= set(simple) and \
        {"OI", "CI", "IO", "NP", "I"} <= set(inherit)

    # --- Samba -----------------------------------------------------------------------
    py = find_samba_python(args.samba_python)
    with tempfile.TemporaryDirectory() as tmp:
        spec_file = Path(tmp) / "specs.json"
        spec_file.write_text(json.dumps(ws.samba_specs()))
        p = subprocess.run([py, "-I", str(RUNNER), str(spec_file)],  # noqa: S603
                           capture_output=True, text=True, check=False, timeout=300)
    if p.returncode != 0:
        print(p.stderr, file=sys.stderr)
        return 1
    samba = json.loads(p.stdout)
    for spec in ws.access_specs():
        cid, req = spec["id"].split("/")
        plan = ws.ACCESS_PLAN.get(cid)
        if plan is None:
            f = ws.FOLLOWUPS[cid]
            base = ws.ACCESS_PLAN[f["base"]]
            owner, dacl, user, privs_ = f.get("owner", base["owner"]), base["dacl"], f["user"], \
                f["privs"]
        else:
            owner, dacl, user, privs_ = plan["owner"], plan["dacl"], plan["user"], \
                plan.get("privs", [])
        granted, status, _ = ws.walk(owner, dacl, user, ws.REQUESTS[req][0], privs_)
        got = samba["access"][spec["id"]]
        checks[f"access:{spec['id']}"] = (got["granted"] is not None) == granted and \
            got["status"] == status
    for cid, (_, _, sddl) in ws.SDDL_PLAN.items():
        parsed = samba["parse"][cid]
        n_aces = len(re.findall(r"\(", sddl))
        sids_ok = all(t[3] == ws.SID_ALIAS_SID[a] for t, a in zip(
            parsed["dacl"] or parsed["sacl"], re.findall(r";;;([A-Z]{2}|S-[\d-]+)\)", sddl),
            strict=True)
            if a in ws.SID_ALIAS_SID)
        checks[f"parse:{cid}"] = len(parsed["dacl"]) + len(parsed["sacl"]) == n_aces and sids_ok
    checks["samba_renders_composites"] = all(
        samba["render"].get(str(rights[t]["value"])) == t for t in ("FA", "FR", "FW", "FX"))

    # --- PowerShell ------------------------------------------------------------------
    masks = ws.all_masks()
    pw = run_pwsh(args.pwsh, masks["file"], masks["registry"])
    checks["pwsh_names"] = pw["file"].get(str(ws.FILE_ALL)) == "FullControl" and \
        pw["file"].get(str(ws.MODIFY)) == "Modify, Synchronize" and \
        pw["registry"].get("131097") == "ReadKey"

    ledger = {"schema": "gemma-cyber/windows-ledger@1", "retrieved": dt.date.today().isoformat(),
              "tools": {"samba": samba["samba"], "powershell": pw["version"]},
              "sources": {k: {"url": URLS[k], "sha256": hashlib.sha256(v.encode()).hexdigest()}
                          for k, v in src.items()},
              "checks": checks, "sddl_rights": rights, "sddl_ace_flags": ace_flags,
              "sddl_ace_types": ace_types, "sd_flags": sd_flags, "sid_aliases": sids,
              "service_rights": svc_rights, "file_rights": file_rights,
              "registry_rights": reg_rights, "privileges": {k: privs[k] for k in sorted(privs)},
              "icacls_rights": simple, "icacls_inheritance": inherit,
              "access": samba["access"], "parse": samba["parse"], "render": samba["render"],
              "mask_names": pw["file"], "registry_names": pw["registry"]}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: Samba {samba['samba']}, PowerShell {pw['version']}; "
          f"{sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
