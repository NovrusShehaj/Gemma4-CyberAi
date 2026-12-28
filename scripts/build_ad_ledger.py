#!/usr/bin/env python
"""Verify the Active Directory constants and behaviours the AD family relies on.

    python scripts/build_ad_ledger.py

Network access to raw.githubusercontent.com only. Writes data/knowledge/ad_ledger.json.

* userAccountControl flags — Samba `libds/common/flags.h`, cross-checked against Wine's
  `lmaccess.h` (both mirror the Windows SDK);
* groupType bits — Samba `flags.h`;
* well-known RIDs — Wine `winnt.h`, Protected Users from Samba `security.idl`;
* the LDAP bitwise-AND matching rule OID — Samba `ldb.h`;
* Kerberos error codes and messages — MIT krb5 `krb5_err.et`; kinit's message format and
  its "Password incorrect" special case — MIT `kinit.c`;
* default clock skew — MIT `init_ctx.c` and Samba's Heimdal `context.c`;
* accountExpires "never" values, pwdLastSet = 0 forcing a change, and the
  lastLogonTimestamp sync interval — Samba `util.c`, `operational.c`, `sam.c`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data/knowledge/ad_ledger.json"
RAW = "https://raw.githubusercontent.com"
SAMBA = f"{RAW}/samba-team/samba/master"
URLS = {
    "samba_flags": f"{SAMBA}/libds/common/flags.h",
    "wine_lmaccess": f"{RAW}/wine-mirror/wine/master/include/lmaccess.h",
    "wine_winnt": f"{RAW}/wine-mirror/wine/master/include/winnt.h",
    "samba_security_idl": f"{SAMBA}/librpc/idl/security.idl",
    "samba_ldb_h": f"{SAMBA}/lib/ldb/include/ldb.h",
    "mit_krb5_err": f"{RAW}/krb5/krb5/master/src/lib/krb5/error_tables/krb5_err.et",
    "mit_kinit": f"{RAW}/krb5/krb5/master/src/clients/kinit/kinit.c",
    "mit_init_ctx": f"{RAW}/krb5/krb5/master/src/lib/krb5/krb/init_ctx.c",
    "samba_heimdal_context": f"{SAMBA}/third_party/heimdal/lib/krb5/context.c",
    "samba_util": f"{SAMBA}/source4/dsdb/common/util.c",
    "samba_operational": f"{SAMBA}/source4/dsdb/samdb/ldb_modules/operational.c",
    "samba_sam": f"{SAMBA}/source4/auth/sam.c",
    "samba_password_hash": f"{SAMBA}/source4/dsdb/samdb/ldb_modules/password_hash.c",
    "ms_security_groups": f"{RAW}/MicrosoftDocs/windowsserverdocs/main/WindowsServerDocs/"
                          "identity/ad-ds/manage/understand-security-groups.md",
    "ms_access_tokens": f"{RAW}/MicrosoftDocs/win32/docs/desktop-src/SecAuthZ/access-tokens.md",
}
UAC_USED = ["UF_ACCOUNTDISABLE", "UF_PASSWD_NOTREQD", "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED",
            "UF_NORMAL_ACCOUNT", "UF_WORKSTATION_TRUST_ACCOUNT", "UF_SERVER_TRUST_ACCOUNT",
            "UF_DONT_EXPIRE_PASSWD", "UF_SMARTCARD_REQUIRED", "UF_TRUSTED_FOR_DELEGATION",
            "UF_NOT_DELEGATED", "UF_USE_DES_KEY_ONLY", "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"]
#: Wine spells two names differently
WINE_NAME = {"UF_DONT_EXPIRE_PASSWD": "UF_DONT_EXPIRE_PASSWD",
             "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION": "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"}
RIDS = ["DOMAIN_USER_RID_ADMIN", "DOMAIN_USER_RID_GUEST", "DOMAIN_GROUP_RID_ADMINS",
        "DOMAIN_GROUP_RID_USERS", "DOMAIN_GROUP_RID_COMPUTERS", "DOMAIN_GROUP_RID_CONTROLLERS",
        "DOMAIN_GROUP_RID_SCHEMA_ADMINS", "DOMAIN_GROUP_RID_ENTERPRISE_ADMINS",
        "DOMAIN_ALIAS_RID_ADMINS", "DOMAIN_ALIAS_RID_USERS", "DOMAIN_ALIAS_RID_ACCOUNT_OPS",
        "DOMAIN_ALIAS_RID_SYSTEM_OPS", "DOMAIN_ALIAS_RID_PRINT_OPS", "DOMAIN_ALIAS_RID_BACKUP_OPS"]
KRB_USED = ["KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN", "KRB5KDC_ERR_CLIENT_REVOKED",
            "KRB5KDC_ERR_KEY_EXP", "KRB5KDC_ERR_PREAUTH_FAILED", "KRB5KRB_AP_ERR_SKEW"]


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
        return str(r.read().decode("utf-8", "replace"))


def defines(text: str, pattern: str) -> dict[str, int]:
    out = {}
    for name, val in re.findall(rf"#define\s+({pattern})\s+(?:__MSABI_LONG\()?(0x[0-9A-Fa-f]+)",
                                text):
        out[name] = int(val, 16)
    return out


def main() -> int:
    src = {k: fetch(u) for k, u in URLS.items()}
    checks: dict[str, bool] = {}

    uac = defines(src["samba_flags"], r"UF_\w+")
    wine_uac = defines(src["wine_lmaccess"], r"UF_\w+")
    checks["uac_present"] = all(n in uac for n in UAC_USED)
    checks["uac_samba_equals_wine"] = all(
        wine_uac.get(WINE_NAME.get(n, n)) == uac.get(n) for n in UAC_USED
        if WINE_NAME.get(n, n) in wine_uac)
    checks["uac_cross_checked"] = sum(WINE_NAME.get(n, n) in wine_uac for n in UAC_USED) >= 8
    gtype = defines(src["samba_flags"], r"GROUP_TYPE_\w+")
    checks["group_type"] = {"GROUP_TYPE_ACCOUNT_GROUP", "GROUP_TYPE_RESOURCE_GROUP",
                            "GROUP_TYPE_UNIVERSAL_GROUP", "GROUP_TYPE_BUILTIN_LOCAL_GROUP",
                            "GROUP_TYPE_SECURITY_ENABLED"} <= set(gtype)

    rids = defines(src["wine_winnt"], r"DOMAIN_(?:USER|GROUP|ALIAS)_RID_\w+")
    m = re.search(r"const int DOMAIN_RID_PROTECTED_USERS\s*=\s*(\d+);", src["samba_security_idl"])
    rids_used = {n: rids.get(n) for n in RIDS}
    rids_used["DOMAIN_RID_PROTECTED_USERS"] = int(m.group(1)) if m else None
    checks["rids"] = all(v is not None for v in rids_used.values())
    builtin = re.search(r"#define SECURITY_BUILTIN_DOMAIN_RID\s+__MSABI_LONG\((0x[0-9A-Fa-f]+)\)",
                        src["wine_winnt"])
    auth = re.search(r"#define SECURITY_AUTHENTICATED_USER_RID\s+__MSABI_LONG\((0x[0-9A-Fa-f]+)\)",
                     src["wine_winnt"])
    checks["builtin_and_auth_rids"] = bool(builtin and auth and int(builtin.group(1), 16) == 32
                                           and int(auth.group(1), 16) == 11)

    checks["world_rid"] = bool(re.search(r"#define SECURITY_WORLD_RID\s+__MSABI_LONG\(0x0+\)",
                                         src["wine_winnt"]))
    flags = src["samba_flags"]
    def macro_parts(name: str) -> set[str]:
        m = re.search(rf"#define {name} \((.*?)\)", flags, re.S)
        body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S) if m else ""
        return set(re.findall(r"GROUP_TYPE_\w+", body))
    checks["gtype_scopes"] = (
        macro_parts("GTYPE_SECURITY_GLOBAL_GROUP")
        == {"GROUP_TYPE_ACCOUNT_GROUP", "GROUP_TYPE_SECURITY_ENABLED"}
        and macro_parts("GTYPE_SECURITY_DOMAIN_LOCAL_GROUP")
        == {"GROUP_TYPE_RESOURCE_GROUP", "GROUP_TYPE_SECURITY_ENABLED"}
        and macro_parts("GTYPE_SECURITY_UNIVERSAL_GROUP")
        == {"GROUP_TYPE_UNIVERSAL_GROUP", "GROUP_TYPE_SECURITY_ENABLED"})
    checks["gtype_builtin_has_domain_local_bit"] = macro_parts(
        "GTYPE_SECURITY_BUILTIN_LOCAL_GROUP") == {
        "GROUP_TYPE_BUILTIN_LOCAL_GROUP", "GROUP_TYPE_RESOURCE_GROUP",
        "GROUP_TYPE_SECURITY_ENABLED"}
    rdu = src["ms_security_groups"].split("### Remote Desktop Users", 1)[-1].split("\n### ", 1)[0]
    tok = src["ms_access_tokens"]
    checks["token_holds_user_sid_and_group_sids"] = all(
        s in tok for s in ("(SID) for the user's account",
                           "SIDs for the groups of which the user is a member"))
    checks["rdu_is_builtin_in_cn_builtin"] = all(
        s in rdu for s in ("S-1-5-32-555", "|Type|Builtin Local|", "CN=Builtin"))
    # Samba keeps a reversible (Primary:CLEARTEXT) copy only when a password is *set* with
    # the flag on: the blob is built from the new password inside setup_supplemental_field.
    ph = src["samba_password_hash"]
    fn = ph.split("static int setup_supplemental_field(", 1)[-1].split("\nstatic int ", 1)[0]
    checks["reversible_copy_made_when_password_set"] = (
        "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED" in fn and '"CLEARTEXT"' in fn
        and "pcb.cleartext\t= *io->n.cleartext_utf16;" in fn)
    m = re.search(r'#define LDB_OID_COMPARATOR_AND\s+"([\d.]+)"', src["samba_ldb_h"])
    bit_and = m.group(1) if m else ""
    checks["ldap_bit_and_oid"] = bit_and == "1.2.840.113556.1.4.803"

    # krb5_err.et lists the protocol codes in order from 0 (KRB5KDC_ERR_NONE)
    entries = re.findall(r'^error_code\s+(\w+),\s*"([^"]*)"', src["mit_krb5_err"], re.M)
    krb = {name: {"code": i, "message": msg} for i, (name, msg) in enumerate(entries)
           if name in KRB_USED}
    checks["krb5_codes"] = (entries and entries[0][0] == "KRB5KDC_ERR_NONE"
                            and krb.get("KRB5KDC_ERR_PREAUTH_FAILED", {}).get("code") == 24
                            and krb.get("KRB5KRB_AP_ERR_SKEW", {}).get("code") == 37
                            and len(krb) == len(KRB_USED)) or False
    kinit = src["mit_kinit"]
    checks["kinit_format"] = ('doing = _("getting initial credentials");' in kinit
                              and 'com_err(progname, ret, _("while %s"), doing);' in kinit)
    checks["kinit_password_incorrect"] = bool(re.search(
        r"pwprompt && ret == KRB5KDC_ERR_PREAUTH_FAILED\)\)\s*\{\s*fprintf\(stderr, "
        r'_\("%s: Password incorrect while %s\\n"\)', kinit))
    checks["clockskew_300"] = ("#define DEFAULT_CLOCKSKEW  300" in src["mit_init_ctx"]
                               and "max_skew, 5 * 60" in src["samba_heimdal_context"])

    util, oper, sam = src["samba_util"], src["samba_operational"], src["samba_sam"]
    checks["account_expires_never"] = bool(re.search(
        r"Windows uses both 0 and 9223372036854775807 \(INT64_MAX\) to\s*\*\s*indicate an "
        r"account doesn't expire", util))
    checks["pwdlastset_zero_must_change"] = bool(
        re.search(r'pwdLastSet = ldb_msg_find_attr_as_int64\(msg, "pwdLastSet", 0\);\s*'
                  r"if \(pwdLastSet == 0\) \{\s*return 0;", oper)
        and re.search(r'"msDS-UserPasswordExpiryTimeComputed", 0\);', sam)
        and re.search(r"if \(\(must_change_time == 0\) && !password_change\) \{\s*"
                      r"[^}]*NT_STATUS_PASSWORD_MUST_CHANGE", sam))
    # "password never expires" (and trust accounts) are checked before pwdLastSet == 0
    checks["no_expiry_overrides_must_change"] = bool(
        re.search(r"#define _UF_NO_EXPIRY_ACCOUNTS \( \\\s*UF_DONT_EXPIRE_PASSWD \| \\\s*"
                  r"UF_TRUST_ACCOUNT_MASK \\\s*\)", oper)
        and re.search(r"if \(userAccountControl & _UF_NO_EXPIRY_ACCOUNTS\) \{\s*return INT64_MAX;"
                      r".*?if \(pwdLastSet == 0\) \{\s*return 0;", oper, re.S))
    checks["logon_sync_interval_14"] = bool(
        re.search(r'"msDS-LogonTimeSyncInterval",\s*14\);', sam)
        and "14 days minus a random percentage of 5 days" in sam)

    ledger = {
        "schema": "gemma-cyber/ad-ledger@1", "retrieved": dt.date.today().isoformat(),
        "sources": {k: {"url": URLS[k], "sha256": hashlib.sha256(v.encode()).hexdigest()}
                    for k, v in src.items()},
        "checks": checks,
        "uac": {n: uac[n] for n in UAC_USED if n in uac},
        "group_type": gtype,
        "rids": rids_used,
        "ldap_bit_and_oid": bit_and,
        "krb5": krb,
        "clockskew_seconds": 300,
        "account_expires_never": [0, 9223372036854775807],
        "logon_sync_interval_days": 14,
    }
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
