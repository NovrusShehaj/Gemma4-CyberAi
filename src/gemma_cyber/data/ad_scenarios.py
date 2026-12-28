"""Active Directory scenarios for the sft_v0.3 active_directory family.

Defensive analysis of real AD data, every constant from data/knowledge/ad_ledger.json
(Samba, Wine and MIT krb5 sources, checked by scripts/build_ad_ledger.py):

* decoding `userAccountControl` and flagging risky settings, with an LDAP filter to find
  the same setting elsewhere;
* identifying well-known SIDs in an access token and deciding whether it is privileged;
* Kerberos client failures — kinit's messages mapped to their causes, and clock skew
  measured against the 300-second default;
* decoding `groupType` (scope, security vs distribution);
* AD time attributes — `accountExpires`, `pwdLastSet = 0`, stale `lastLogonTimestamp`.

The benchmarks test the well-known attacks (`RESERVED`); no scenario covers them.
"""

from __future__ import annotations

import datetime as dt
import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gemma_cyber.data import log_scenarios as ls

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/ad_ledger.json"
WIN = dt.datetime(1601, 1, 1)

RESERVED: dict[str, str] = {
    "v2 ad-0101 / ad-0107 / v1 win-0001 / v3 kerberoast items / log-0107 / det-0106":
        "Kerberoasting, RC4 service tickets, gMSA as its fix",
    "v2 ad-0102": "AS-REP roasting (pre-authentication disabled)",
    "v2 ad-0103 / win-0102 / v3-attack-pass_the_hash": "pass-the-hash, NTLM relay",
    "v2 ad-0104 / ad-0108 / v3-proto-golden-key": "krbtgt, Golden Tickets, double reset",
    "v2 ad-0105 / v3-attack-dcsync": "DCSync",
    "v2 ad-0106": "BloodHound attack paths",
    "v3-attack-llmnr_nbtns_poisoning": "LLMNR/NBT-NS poisoning",
}

FLAG_TEXT: dict[str, str] = {
    "UF_ACCOUNTDISABLE": "the account is disabled",
    "UF_PASSWD_NOTREQD": "no password is required — the account may have an empty one",
    "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED": "a password set while this is on is also stored with "
                                          "reversible encryption",
    "UF_NORMAL_ACCOUNT": "a normal user account",
    "UF_WORKSTATION_TRUST_ACCOUNT": "a computer account (workstation or member server)",
    "UF_SERVER_TRUST_ACCOUNT": "a domain controller's computer account",
    "UF_DONT_EXPIRE_PASSWD": "the password never expires",
    "UF_SMARTCARD_REQUIRED": "interactive logon requires a smart card",
    "UF_TRUSTED_FOR_DELEGATION": "trusted for unconstrained delegation",
    "UF_NOT_DELEGATED": "marked sensitive: its credentials cannot be delegated",
    "UF_USE_DES_KEY_ONLY": "restricted to DES keys for Kerberos",
    "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION": "trusted to authenticate for delegation "
                                                 "(protocol transition)",
}

RID_NAME: dict[str, str] = {
    "DOMAIN_USER_RID_ADMIN": "the built-in Administrator account",
    "DOMAIN_USER_RID_GUEST": "the built-in Guest account",
    "DOMAIN_GROUP_RID_ADMINS": "Domain Admins",
    "DOMAIN_GROUP_RID_USERS": "Domain Users",
    "DOMAIN_GROUP_RID_COMPUTERS": "Domain Computers",
    "DOMAIN_GROUP_RID_CONTROLLERS": "Domain Controllers",
    "DOMAIN_GROUP_RID_SCHEMA_ADMINS": "Schema Admins",
    "DOMAIN_GROUP_RID_ENTERPRISE_ADMINS": "Enterprise Admins",
    "DOMAIN_RID_PROTECTED_USERS": "Protected Users",
    "DOMAIN_ALIAS_RID_ADMINS": "BUILTIN\\Administrators",
    "DOMAIN_ALIAS_RID_USERS": "BUILTIN\\Users",
    "DOMAIN_ALIAS_RID_ACCOUNT_OPS": "Account Operators",
    "DOMAIN_ALIAS_RID_SYSTEM_OPS": "Server Operators",
    "DOMAIN_ALIAS_RID_PRINT_OPS": "Print Operators",
    "DOMAIN_ALIAS_RID_BACKUP_OPS": "Backup Operators",
}
PRIVILEGED = {"DOMAIN_GROUP_RID_ADMINS", "DOMAIN_GROUP_RID_SCHEMA_ADMINS",
              "DOMAIN_GROUP_RID_ENTERPRISE_ADMINS", "DOMAIN_ALIAS_RID_ADMINS",
              "DOMAIN_ALIAS_RID_ACCOUNT_OPS", "DOMAIN_ALIAS_RID_SYSTEM_OPS",
              "DOMAIN_ALIAS_RID_PRINT_OPS", "DOMAIN_ALIAS_RID_BACKUP_OPS",
              "DOMAIN_GROUP_RID_CONTROLLERS"}
BUILTIN = {k for k in RID_NAME if k.startswith("DOMAIN_ALIAS_")}


@dataclass
class AdCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_ad_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"AD ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


def _domain_sid(rng: random.Random) -> str:
    return (f"S-1-5-21-{rng.randint(10**9, 4 * 10**9)}-{rng.randint(10**9, 4 * 10**9)}-"
            f"{rng.randint(10**8, 4 * 10**9)}")


def filetime(t: dt.datetime) -> int:
    return int((t - WIN).total_seconds()) * 10_000_000


def from_filetime(v: int) -> dt.datetime:
    return WIN + dt.timedelta(seconds=v // 10_000_000)


# ----------------------------------------------------------------------------------
# 1. userAccountControl
# ----------------------------------------------------------------------------------

#: (account type flag, extra flags, account name)
UAC_PLAN: list[tuple[str, list[str], str]] = [
    ("UF_NORMAL_ACCOUNT", ["UF_DONT_EXPIRE_PASSWD"], "svc_reporting"),
    ("UF_NORMAL_ACCOUNT", ["UF_PASSWD_NOTREQD"], "kiosk_lobby"),
    ("UF_NORMAL_ACCOUNT", ["UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED", "UF_DONT_EXPIRE_PASSWD"],
     "legacy_radius"),
    ("UF_NORMAL_ACCOUNT", ["UF_NOT_DELEGATED", "UF_SMARTCARD_REQUIRED"], "adm_tier0_ops"),
    ("UF_NORMAL_ACCOUNT", ["UF_ACCOUNTDISABLE", "UF_DONT_EXPIRE_PASSWD"], "contractor_2023"),
    ("UF_WORKSTATION_TRUST_ACCOUNT", [], "WS-ENG-221$"),
    ("UF_WORKSTATION_TRUST_ACCOUNT", ["UF_TRUSTED_FOR_DELEGATION"], "SRV-APP-11$"),
    ("UF_SERVER_TRUST_ACCOUNT", ["UF_TRUSTED_FOR_DELEGATION"], "DC02$"),
    ("UF_NORMAL_ACCOUNT", ["UF_TRUSTED_FOR_DELEGATION"], "svc_webfront"),
    ("UF_NORMAL_ACCOUNT", ["UF_USE_DES_KEY_ONLY"], "svc_mainframe_gw"),
    ("UF_WORKSTATION_TRUST_ACCOUNT", ["UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"],
     "SRV-WEB-04$"),
    ("UF_NORMAL_ACCOUNT", ["UF_DONT_EXPIRE_PASSWD", "UF_PASSWD_NOTREQD"], "scanner_upload"),
    ("UF_NORMAL_ACCOUNT", [], "lnguyen"),
    ("UF_NORMAL_ACCOUNT", ["UF_SMARTCARD_REQUIRED", "UF_DONT_EXPIRE_PASSWD"], "adm_hschmidt"),
    ("UF_NORMAL_ACCOUNT", ["UF_ACCOUNTDISABLE", "UF_PASSWD_NOTREQD"], "temp_audit"),
    ("UF_NORMAL_ACCOUNT", ["UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED"], "wifi_guest_portal"),
]


def _uac_case(i: int, kind_flag: str, extra: list[str], name: str, L: dict[str, Any],
              rng: random.Random) -> AdCase:
    U = L["uac"]
    flags = [kind_flag, *extra]
    value = sum(U[f] for f in flags)
    oid = L["ldap_bit_and_oid"]
    obj = "computer" if kind_flag != "UF_NORMAL_ACCOUNT" else "user"
    prompt = (f"```\ndn: CN={name.rstrip('$')},OU=Accounts,DC=corp,DC=example\n"
              f"objectClass: {obj}\nsAMAccountName: {name}\nuserAccountControl: {value}\n```\n"
              + _pick(rng, ["Decode this userAccountControl value. Does anything need attention?",
                            "What does this account's userAccountControl say about it?",
                            "Audit this account's flags."]))
    parts = " + ".join(f"0x{U[f]:X} ({f})" for f in sorted(flags, key=lambda f: U[f]))
    lines = [f"- `{f}` — {FLAG_TEXT[f]}." for f in sorted(flags, key=lambda f: U[f])]
    disabled = "UF_ACCOUNTDISABLE" in flags
    issues, fix_flag = [], None
    if "UF_PASSWD_NOTREQD" in flags:
        issues.append("no password is required, so it may have none — set a strong password "
                      "and clear the flag")
        fix_flag = fix_flag or "UF_PASSWD_NOTREQD"
    if "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED" in flags:
        issues.append("reversible storage is enabled. The directory can only keep a "
                      "reversible copy of a password it was given while the flag was on, so "
                      "the current password is recoverable from the directory database if it "
                      "was set after the flag was enabled — the attribute alone doesn't say. "
                      "Clear the flag (only legacy protocols need it), then reset the password "
                      "so any reversible copy is replaced")
        fix_flag = fix_flag or "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED"
    if "UF_TRUSTED_FOR_DELEGATION" in flags and kind_flag != "UF_SERVER_TRUST_ACCOUNT":
        issues.append("unconstrained delegation outside a domain controller: anyone who "
                      "authenticates to it leaves a reusable ticket there — move to "
                      "constrained or resource-based delegation")
        fix_flag = fix_flag or "UF_TRUSTED_FOR_DELEGATION"
    if "UF_USE_DES_KEY_ONLY" in flags:
        issues.append("DES is obsolete, weak encryption — clear the flag and make sure the "
                      "account has AES keys (reset its password)")
        fix_flag = fix_flag or "UF_USE_DES_KEY_ONLY"
    if "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION" in flags:
        issues.append("it can obtain tickets on users' behalf to the services in its "
                      "`msDS-AllowedToDelegateTo` without their password — review that list")
        fix_flag = fix_flag or "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"
    if "UF_DONT_EXPIRE_PASSWD" in flags and not issues:
        issues.append("the password never expires — common for service accounts, but check "
                      "its age (`pwdLastSet`) and length, and prefer a managed account")
        fix_flag = fix_flag or "UF_DONT_EXPIRE_PASSWD"
    if issues:
        verdict = ("**Needs attention:** " + "; ".join(issues) + "."
                   + (" It is disabled now, but the settings return if anyone re-enables it."
                      if disabled else ""))
    elif kind_flag == "UF_SERVER_TRUST_ACCOUNT":
        verdict = ("**Expected:** domain controllers are trusted for delegation by design; "
                   "this is a normal DC account.")
    elif {"UF_NOT_DELEGATED", "UF_SMARTCARD_REQUIRED"} & set(flags):
        verdict = ("**Nothing risky — these are protective settings**, as expected for an "
                   "administrative account.")
    else:
        verdict = "**Nothing unusual:** a plain, enabled account."
    find = ""
    if fix_flag:
        find = (f"\n\n**Find the others:** `(userAccountControl:{oid}:={U[fix_flag]})` — "
                f"`{oid}` is LDAP's bitwise-AND matching rule, so it matches any account with "
                f"that bit set.")
    a = (f"**Decode:** {value} = 0x{value:X} = {parts}.\n" + "\n".join(lines)
         + f"\n\n{verdict}{find}")
    return AdCase(f"v3-ad-uac-{i:02d}", "uac", "+".join(extra) or "plain", prompt, a,
                  {"value": value, "flags": flags}, "intermediate" if len(flags) < 3 else "advanced")


# ----------------------------------------------------------------------------------
# 2. well-known SIDs
# ----------------------------------------------------------------------------------

SID_PLAN: list[tuple[str, list[str]]] = [
    ("user-plain", []),
    ("user-da", ["DOMAIN_GROUP_RID_ADMINS"]),
    ("user-ea", ["DOMAIN_GROUP_RID_ENTERPRISE_ADMINS"]),
    ("user-schema", ["DOMAIN_GROUP_RID_SCHEMA_ADMINS"]),
    ("user-backup", ["DOMAIN_ALIAS_RID_BACKUP_OPS"]),
    ("user-acctops", ["DOMAIN_ALIAS_RID_ACCOUNT_OPS"]),
    ("user-serverops", ["DOMAIN_ALIAS_RID_SYSTEM_OPS"]),
    ("user-protected-da", ["DOMAIN_GROUP_RID_ADMINS", "DOMAIN_RID_PROTECTED_USERS"]),
    ("rid500", []),
    ("computer", []),
    ("dc", []),
    ("local-admin", ["DOMAIN_ALIAS_RID_ADMINS"]),
]


def _sid_case(i: int, variant: str, extra: list[str], L: dict[str, Any],
              rng: random.Random) -> AdCase:
    R = L["rids"]
    dom = _domain_sid(rng)

    def sid(const: str) -> str:
        return f"S-1-5-32-{R[const]}" if const in BUILTIN else f"{dom}-{R[const]}"

    user = rng.choice(ls.PEOPLE)
    if variant == "rid500":
        acct = rng.choice(["ops_support", "svc_maint", "itadmin2"])
        prompt = (f"An account in the domain has `sAMAccountName: {acct}` and "
                  f"`objectSid: {dom}-{R['DOMAIN_USER_RID_ADMIN']}`. Its description says "
                  f"\"support account\". Anything notable?")
        a = (f"**Yes — it is the domain's built-in Administrator account, renamed.** The "
             f"last part of the SID, the RID, is {R['DOMAIN_USER_RID_ADMIN']}, which "
             f"always identifies the built-in Administrator; renaming changes only the "
             f"name. Treat `{acct}` as highly privileged: protect it, monitor its use, and "
             f"keep it for emergencies.")
        return AdCase(f"v3-ad-sid-{variant}", "sid", variant, prompt, a,
                      {"privileged": True}, "advanced")
    groups: list[str] = []
    if variant in ("computer", "dc"):
        name = rng.choice(ls.WIN_SRV) if variant == "computer" else rng.choice(ls.WIN_DC)
        base = ["DOMAIN_GROUP_RID_COMPUTERS" if variant == "computer"
                else "DOMAIN_GROUP_RID_CONTROLLERS"]
        who = acct = f"the computer account `{name}$`"
    else:
        base = ["DOMAIN_GROUP_RID_USERS", "DOMAIN_ALIAS_RID_USERS"]
        acct = f"`{user}`"
        who = acct if variant != "local-admin" else f"`{user}` on a member server"
    groups = base + extra
    own_rid = rng.randint(1100, 1400)
    sids = ["S-1-1-0", "S-1-5-11"] + [sid(g) for g in groups] + [f"{dom}-{own_rid}"]
    rng.shuffle(sids)
    prompt = (f"SIDs in the access token of {who}:\n```\n" + "\n".join(sids) + "\n```\n"
              + _pick(rng, ["Identify the well-known SIDs. Is this token privileged?",
                            "Which of these groups matter for privilege?",
                            "Does this account hold administrative rights?"]))
    rows = []
    for s in sids:
        if s == "S-1-1-0":
            rows.append(f"- `{s}` — Everyone")
        elif s == "S-1-5-11":
            rows.append(f"- `{s}` — Authenticated Users")
        else:
            rid = int(s.rsplit("-", 1)[1])
            const = next((c for c in groups if R[c] == rid
                          and (s.startswith("S-1-5-32-") == (c in BUILTIN))), None)
            rows.append(f"- `{s}` — " + (f"{RID_NAME[const]} (RID {rid})" if const else
                                         f"RID {rid}: not well-known — a principal (user, "
                                         f"group or computer) created in this domain"))
    priv = [g for g in groups if g in PRIVILEGED]
    if variant == "dc":
        verdict = ("**This is a domain controller.** Domain Controllers (RID 516) is in the "
                   "token — the account is a DC's, with the control over the domain that "
                   "implies.")
    elif variant == "local-admin":
        verdict = ("**Privileged on that machine:** BUILTIN\\Administrators (S-1-5-32-544) "
                   "in a member server's token means local administrator there — not in the "
                   "domain. Check whether that access is intended.")
    elif priv:
        names = ", ".join(RID_NAME[g] for g in priv)
        verdict = f"**Privileged:** {names}."
        if "DOMAIN_ALIAS_RID_BACKUP_OPS" in priv or "DOMAIN_ALIAS_RID_ACCOUNT_OPS" in priv \
                or "DOMAIN_ALIAS_RID_SYSTEM_OPS" in priv:
            verdict += (" Operator groups are easy to overlook, but their default rights on "
                        "domain controllers make them effectively administrative — audit "
                        "them like Domain Admins and keep them empty where possible.")
        if "DOMAIN_RID_PROTECTED_USERS" in groups:
            verdict += (" It is also in Protected Users (RID 525), which applies extra "
                        "credential protections to its members — good practice for an admin "
                        "account, not a privilege.")
    else:
        verdict = ("**Not privileged:** only default groups (Everyone, Authenticated Users, "
                   "Domain Users / Domain Computers, BUILTIN\\Users) plus the account's own "
                   "SID.")
    own = (f"\n\n**RID {own_rid}:** every access token carries the account's own SID, and "
           f"this is the only SID here that isn't a well-known group — so it is almost "
           f"certainly the SID of {acct} itself, not a group. Resolve it in the directory to "
           f"be sure.")
    a = "**The SIDs:**\n" + "\n".join(rows) + own + f"\n\n{verdict}"
    return AdCase(f"v3-ad-sid-{variant}", "sid", variant, prompt, a,
                  {"privileged": bool(priv) or variant in ("dc", "local-admin")},
                  "intermediate" if variant in ("user-plain", "user-da", "computer") else "advanced")


# ----------------------------------------------------------------------------------
# 3. Kerberos client failures
# ----------------------------------------------------------------------------------

KRB_PLAN = ["pw-wrong", "pw-wrong", "keytab-stale", "revoked", "revoked", "expired-keytab",
            "unknown", "skew", "skew", "skew", "no-skew", "no-skew"]


def _krb_case(i: int, variant: str, L: dict[str, Any], rng: random.Random) -> AdCase:
    K, skew_max = L["krb5"], L["clockskew_seconds"]
    user = rng.choice(ls.PEOPLE)
    realm = "CORP.EXAMPLE"
    svc = rng.choice(["svc_backup", "svc_reports", "svc_ci"])

    def msg(name: str) -> str:
        return f"kinit: {K[name]['message']} while getting initial credentials"

    if variant == "pw-wrong":
        out = f"$ kinit {user}@{realm}\nPassword for {user}@{realm}:\nkinit: Password incorrect while getting initial credentials"
        code = K['KRB5KDC_ERR_PREAUTH_FAILED']['code']
        a = _pick(rng, [
            f"**The password typed for `{user}` was wrong.** kinit prints `Password incorrect` "
            f"when it prompted for a password and the KDC rejected pre-authentication "
            f"(`KRB5KDC_ERR_PREAUTH_FAILED`, code {code}). Retype it; repeated failures count "
            f"toward the domain's lockout policy.",
            f"**Wrong password.** kinit asked for `{user}@{realm}`'s password, and the KDC "
            f"refused it (`KRB5KDC_ERR_PREAUTH_FAILED`, code {code}) — that combination is "
            f"what kinit reports as `Password incorrect`. If `{user}` is sure of the password, "
            f"check whether it was changed recently; keep failures low to avoid a lockout.",
        ])
    elif variant == "keytab-stale":
        out = f"$ kinit -k -t /etc/{svc}.keytab {svc}@{realm}\n{msg('KRB5KDC_ERR_PREAUTH_FAILED')}"
        a = (f"**The keytab's key no longer matches the account.** "
             f"`{K['KRB5KDC_ERR_PREAUTH_FAILED']['message']}` is error code "
             f"{K['KRB5KDC_ERR_PREAUTH_FAILED']['code']} (`KRB5KDC_ERR_PREAUTH_FAILED`). With a "
             f"keytab there is no password prompt, so kinit doesn't print \"Password "
             f"incorrect\" — the usual cause is that `{svc}`'s password was changed after the "
             f"keytab was made. Regenerate the keytab from the current password.")
    elif variant == "revoked":
        out = f"$ kinit {user}@{realm}\nPassword for {user}@{realm}:\n{msg('KRB5KDC_ERR_CLIENT_REVOKED')}"
        rk = K['KRB5KDC_ERR_CLIENT_REVOKED']
        a = _pick(rng, [
            f"**The account itself is refused, not the password.** `{rk['message']}` is code "
            f"{rk['code']} (`KRB5KDC_ERR_CLIENT_REVOKED`); in AD that typically means the "
            f"account is disabled, locked out or expired. Check `{user}` in the directory: the "
            f"disabled bit (0x2) of `userAccountControl`, its lockout state, and "
            f"`accountExpires`.",
            f"**`{user}`'s account is blocked at the KDC.** Code {rk['code']} "
            f"(`{rk['message']}`) is about the account's status, so a password reset alone "
            f"won't help. In AD look for one of three causes: disabled (bit 0x2 in "
            f"`userAccountControl`), locked out, or past its `accountExpires` date.",
        ])
    elif variant == "expired-keytab":
        out = f"$ kinit -k -t /etc/{svc}.keytab {svc}@{realm}\n{msg('KRB5KDC_ERR_KEY_EXP')}"
        a = (f"**`{svc}`'s password has expired.** `{K['KRB5KDC_ERR_KEY_EXP']['message']}` is "
             f"code {K['KRB5KDC_ERR_KEY_EXP']['code']} (`KRB5KDC_ERR_KEY_EXP`). A keytab can't "
             f"change a password, so the job fails until someone sets a new one — then "
             f"regenerate the keytab. Decide whether this service account should have an "
             f"expiring password at all, and alert before expiry if it does.")
    elif variant == "unknown":
        typo = user[:2] + user[3] + user[2] + user[4:]
        out = f"$ kinit {typo}@{realm}\n{msg('KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN')}"
        a = (f"**The KDC has no such account.** "
             f"`{K['KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN']['message']}` is code "
             f"{K['KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN']['code']} "
             f"(`KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN`). `{typo}` looks like a typo for `{user}`; "
             f"also check the realm (`{realm}`) is the right one. No password was even asked "
             f"for, which fits.")
    else:
        dc_t = dt.datetime(2026, rng.randint(1, 11), rng.randint(1, 28), rng.randint(7, 18),
                           rng.randint(0, 59), rng.randint(0, 59))
        off = rng.choice([1, -1]) * (rng.randint(340, 1900) if variant == "skew"
                                     else rng.randint(20, 240))
        cl_t = dc_t + dt.timedelta(seconds=off)
        err = (msg("KRB5KRB_AP_ERR_SKEW") if variant == "skew"
               else "kinit: Password incorrect while getting initial credentials")
        out = (f"client$ date -u\n{cl_t:%a %b %d %H:%M:%S UTC %Y}\n"
               f"dc$ date -u\n{dc_t:%a %b %d %H:%M:%S UTC %Y}\n"
               f"client$ kinit {user}@{realm}\n{err}")
        d = abs(off)
        if variant == "skew":
            a = (f"**Clock skew — confirmed.** The client is {d} seconds "
                 f"{'ahead of' if off > 0 else 'behind'} the DC ({d // 60} min {d % 60} s), "
                 f"over the 300-second default tolerance (MIT krb5's and Samba's KDC "
                 f"default). `{K['KRB5KRB_AP_ERR_SKEW']['message']}` is code "
                 f"{K['KRB5KRB_AP_ERR_SKEW']['code']}. Fix the client's time source (NTP "
                 f"against the domain's time hierarchy), then retry.")
        else:
            a = _pick(rng, [
                f"**No — clock skew isn't the cause.** The clocks differ by {d} seconds, "
                f"within the {skew_max}-second default, and a skew failure has its own message "
                f"(`{K['KRB5KRB_AP_ERR_SKEW']['message']}`). `Password incorrect` means the "
                f"password was wrong.",
                f"**Unlikely.** {d} seconds apart is well inside the {skew_max}-second "
                f"tolerance, and kinit would have said `{K['KRB5KRB_AP_ERR_SKEW']['message']}` "
                f"if time were the problem. This message is a rejected password — have "
                f"`{user}` retype it.",
            ])
        out_facts = {"skew": d}
        q = _pick(rng, ["Diagnose this Kerberos failure.", "Why does kinit fail here?",
                        "What is wrong, and how do you fix it?"])
        if variant == "no-skew":
            q = "Could clock skew be the reason kinit fails?"
        return AdCase(f"v3-ad-krb-{variant}-{i:02d}", "krb", variant,
                      f"A Linux host joined to the domain:\n```\n{out}\n```\n{q}", a, out_facts,
                      "advanced")
    q = _pick(rng, ["Diagnose this Kerberos failure.", "Why does kinit fail here?",
                    "What is wrong, and how do you fix it?"])
    return AdCase(f"v3-ad-krb-{variant}-{i:02d}", "krb", variant,
                  f"A Linux host joined to the domain:\n```\n{out}\n```\n{q}", a, {},
                  "intermediate")


# ----------------------------------------------------------------------------------
# 4. groupType
# ----------------------------------------------------------------------------------

#: (group name, scope flag, security?)
GROUP_PLAN: list[tuple[str, str, bool]] = [
    ("Finance-Share-RW", "GROUP_TYPE_RESOURCE_GROUP", True),
    ("Helpdesk-Staff", "GROUP_TYPE_ACCOUNT_GROUP", True),
    ("All-Engineering-Forest", "GROUP_TYPE_UNIVERSAL_GROUP", True),
    ("Remote Desktop Users", "GROUP_TYPE_BUILTIN_LOCAL_GROUP", True),
    ("Newsletter-Subscribers", "GROUP_TYPE_ACCOUNT_GROUP", False),
    ("Office-Berlin-Announce", "GROUP_TYPE_RESOURCE_GROUP", False),
    ("Company-All-Hands", "GROUP_TYPE_UNIVERSAL_GROUP", False),
    ("Payroll-Approvers", "GROUP_TYPE_ACCOUNT_GROUP", True),
]
SCOPE = {"GROUP_TYPE_ACCOUNT_GROUP": "global", "GROUP_TYPE_RESOURCE_GROUP": "domain local",
         "GROUP_TYPE_UNIVERSAL_GROUP": "universal",
         "GROUP_TYPE_BUILTIN_LOCAL_GROUP": "builtin local"}


def _group_case(i: int, name: str, scope: str, security: bool, L: dict[str, Any],
                rng: random.Random) -> AdCase:
    G = L["group_type"]
    builtin = scope == "GROUP_TYPE_BUILTIN_LOCAL_GROUP"
    # Builtin groups also carry the domain-local bit (Samba GTYPE_SECURITY_BUILTIN_LOCAL_GROUP).
    bits = G[scope] | (G["GROUP_TYPE_RESOURCE_GROUP"] if builtin else 0)
    unsigned = bits | (G["GROUP_TYPE_SECURITY_ENABLED"] if security else 0)
    signed = unsigned - (1 << 32) if unsigned >= 1 << 31 else unsigned
    container = "CN=Builtin" if builtin else "OU=Groups"
    prompt = (f"```\ndn: CN={name},{container},DC=corp,DC=example\nobjectClass: group\n"
              f"groupType: {signed}\n```\n"
              + _pick(rng, [f"What kind of group is this? Can `{name}` be used to grant access "
                            f"to a file share?",
                            "Decode this groupType.",
                            f"Someone wants to put `{name}` on a folder's permissions. Will that "
                            f"work?"]))
    sign_txt = (f"LDAP shows it as a signed 32-bit number; {signed} is 0x{unsigned:08X}"
                if signed < 0 else f"{signed} is 0x{unsigned:08X}")
    parts = [f"0x{G[scope]:X} (`{scope}`: {SCOPE[scope]} scope)"]
    if builtin:
        parts.append(f"0x{G['GROUP_TYPE_RESOURCE_GROUP']:X} (`GROUP_TYPE_RESOURCE_GROUP`: "
                     "domain local)")
    if security:
        parts.append(f"0x{G['GROUP_TYPE_SECURITY_ENABLED']:X} (`GROUP_TYPE_SECURITY_ENABLED`)")
    a = f"**Decode:** {sign_txt} = {' + '.join(parts)}.\n\n"
    if security:
        a += (f"**`{name}` is a {SCOPE[scope]} security group** — it appears in its members' "
              f"access tokens, so it can be used to grant permissions, e.g. on a file share.")
        if builtin:
            a += (" Builtin groups always carry both scope bits — builtin and domain local — "
                  "and live in the domain's `CN=Builtin` container, created with the domain "
                  "on its DCs.")
    else:
        a += (f"**`{name}` is a {SCOPE[scope]} distribution group** — the security bit "
              f"(0x80000000) is not set, so it is for e-mail lists only: it never appears in "
              f"access tokens and can't grant permissions. To use it for access, convert it to "
              f"a security group (or create one).")
    return AdCase(f"v3-ad-group-{i:02d}", "group", f"{SCOPE[scope]}-{'sec' if security else 'dist'}",
                  prompt, a, {"signed": signed, "security": security}, "intermediate")


# ----------------------------------------------------------------------------------
# 5. time attributes
# ----------------------------------------------------------------------------------

TIME_PLAN = ["exp-max", "exp-zero", "exp-past", "exp-future", "pwd-zero", "pwd-zero",
             "stale", "stale", "stale", "stale", "stale", "stale"]


def _time_case(i: int, variant: str, L: dict[str, Any], rng: random.Random) -> AdCase:
    today = dt.datetime(2026, rng.randint(3, 11), rng.randint(1, 28))
    user = rng.choice(ls.PEOPLE)
    sync = L["logon_sync_interval_days"]
    if variant.startswith("exp"):
        if variant == "exp-max":
            v = L["account_expires_never"][1]
        elif variant == "exp-zero":
            v = 0
        else:
            when = today + dt.timedelta(days=rng.randint(20, 300) * (-1 if variant == "exp-past" else 1))
            v = filetime(when)
        prompt = (f"Today is {today:%Y-%m-%d}.\n```\nsAMAccountName: {user}\naccountExpires: {v}\n"
                  f"```\nWhen does this account expire?")
        if v == L["account_expires_never"][1]:
            a = (f"**Never.** 9223372036854775807 is the largest signed 64-bit value, which AD "
                 f"sets on new accounts to mean \"no expiry\" — it isn't a date. `{user}`'s "
                 f"account has never had an expiry date set.")
        elif v == 0:
            a = (f"**Never — `0` also means no expiry.** Windows writes 0 when an account that "
                 f"had an expiry date is switched back to \"never\" (new accounts get "
                 f"9223372036854775807 instead), so `{user}` probably had an end date that was "
                 f"removed — other provisioning tools can also write 0, so check the account's "
                 f"history if that matters, e.g. for a contractor.")
        else:
            d = from_filetime(v)
            a = (f"**{d:%Y-%m-%d %H:%M:%S} UTC.** `accountExpires` is a FILETIME (100-ns units "
                 f"since 1601-01-01 UTC): {v} / 10,000,000 − 11,644,473,600 = "
                 f"{int((d - dt.datetime(1970, 1, 1)).total_seconds())} Unix seconds. "
                 + (f"That is in the past: the account expired {(today - d).days} days ago and "
                    f"can't log on." if variant == "exp-past" else
                    f"That is {(d - today).days} days from now."))
        return AdCase(f"v3-ad-time-{variant}-{i:02d}", "time", variant, prompt, a, {"value": v},
                      "intermediate")
    if variant == "pwd-zero" and i % 2 == 0:
        prompt = (f"```\nsAMAccountName: {user}\npwdLastSet: 0\nuserAccountControl: 512\n```\n"
                  f"{user} says they were told to change their password at logon. Why?")
        a = (f"**`{user}` must change the password at next logon.** `pwdLastSet: 0` is how AD "
             f"marks \"user must change password\": the computed password-expiry time "
             f"(`msDS-UserPasswordExpiryTimeComputed`) becomes 0, already expired, so logons "
             f"are refused until a new password is set. An administrator set this (e.g. after a "
             f"reset) — confirm it was intended.")
    elif variant == "pwd-zero":
        uac = L["uac"]["UF_NORMAL_ACCOUNT"] + L["uac"]["UF_DONT_EXPIRE_PASSWD"]
        prompt = (f"```\nsAMAccountName: {user}\npwdLastSet: 0\nuserAccountControl: {uac}\n```\n"
                  f"An administrator set \"must change password at next logon\" on `{user}`. "
                  f"Will it be enforced?")
        a = (f"**No.** {uac} includes `UF_DONT_EXPIRE_PASSWD` (0x10000). An account whose "
             f"password never expires gets a computed expiry of \"never\" before `pwdLastSet` "
             f"is even considered, so `pwdLastSet: 0` has no effect here and `{user}` won't be "
             f"made to change it. Clear \"password never expires\" first if the change must be "
             f"forced.")
    if variant == "pwd-zero":  # both branches above
        return AdCase(f"v3-ad-time-{variant}-{i:02d}", "time", variant, prompt, a, {},
                      "intermediate")
    names = rng.sample(ls.PEOPLE, 5)
    rows: list[str] = []
    days: dict[str, int | None] = {}
    for n in names:
        if rng.random() < 0.15:
            rows.append(f"{n:<14} (not set)")
            days[n] = None
            continue
        ago = rng.choice([rng.randint(2, 60), rng.randint(91, 103), rng.randint(110, 400)])
        v = filetime(today - dt.timedelta(days=ago, hours=rng.randint(0, 20)))
        rows.append(f"{n:<14} {v}")
        days[n] = (today - from_filetime(v)).days
    prompt = (f"Today is {today:%Y-%m-%d}. Policy: disable accounts inactive for more than 90 "
              f"days.\n```\nsAMAccountName lastLogonTimestamp\n" + "\n".join(rows) + "\n```\n"
              "Which accounts are inactive?")
    sure = [n for n, d in days.items() if d is not None and d > 90 + sync]
    border = [n for n, d in days.items() if d is not None and 90 < d <= 90 + sync]
    active = [n for n, d in days.items() if d is not None and d <= 90]
    never = [n for n, d in days.items() if d is None]

    def fmt(ns: list[str]) -> str:
        return ", ".join(f"`{n}` ({days[n]} days)" for n in ns) or "none"
    a = (f"`lastLogonTimestamp` is a FILETIME; converting each to a date and counting back from "
         f"{today:%Y-%m-%d}:\n\n"
         f"- **Inactive for certain:** {fmt(sure)}.\n"
         f"- **Probably inactive — confirm first:** {fmt(border)}. The attribute is only "
         f"updated when it is more than `msDS-LogonTimeSyncInterval` days old (default {sync}, "
         f"minus a random part of 5), so it can lag the real last logon by up to {sync} days.\n"
         f"- **Active:** {fmt(active)}.\n"
         + (f"- **No value:** {', '.join(f'`{n}`' for n in never)} — no logon recorded; "
            f"check whether the account was ever used before disabling it.\n" if never else "")
         + "\nBefore disabling, check recent logon events for the accounts in question.")
    return AdCase(f"v3-ad-time-{variant}-{i:02d}", "time", variant, prompt, a,
                  {"days": days, "today": today.isoformat()}, "advanced")


def generate(ledger: dict[str, Any]) -> list[AdCase]:
    cases = []
    for i, (kf, extra, name) in enumerate(UAC_PLAN):
        cases.append(_uac_case(i, kf, extra, name, ledger, random.Random(f"ad-uac-{i}")))
    for i, (variant, extra) in enumerate(SID_PLAN):
        cases.append(_sid_case(i, variant, extra, ledger, random.Random(f"ad-sid-{i}")))
    for i, variant in enumerate(KRB_PLAN):
        cases.append(_krb_case(i, variant, ledger, random.Random(f"ad-krb-{i}")))
    for i, (name, scope, sec) in enumerate(GROUP_PLAN):
        cases.append(_group_case(i, name, scope, sec, ledger, random.Random(f"ad-group-{i}")))
    for i, variant in enumerate(TIME_PLAN):
        cases.append(_time_case(i, variant, ledger, random.Random(f"ad-time-{i}")))
    return cases
