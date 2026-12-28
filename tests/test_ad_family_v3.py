"""The sft_v0.3 active-directory family: constants cross-checked, verdicts re-derived.

The ledger's constants come from Samba, Wine and MIT krb5; here they are compared with
the documented Windows values (a second source), and every answer's decoding, verdict and
arithmetic is recomputed from the data in its prompt.
"""

from __future__ import annotations

import datetime as dt
import re

import pytest

from gemma_cyber.data import ad_scenarios as ad
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3

#: documented Windows values (ADS_USER_FLAG_ENUM / well-known RIDs / RFC 4120 codes)
UAC = {"UF_ACCOUNTDISABLE": 0x2, "UF_PASSWD_NOTREQD": 0x20,
       "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED": 0x80, "UF_NORMAL_ACCOUNT": 0x200,
       "UF_WORKSTATION_TRUST_ACCOUNT": 0x1000, "UF_SERVER_TRUST_ACCOUNT": 0x2000,
       "UF_DONT_EXPIRE_PASSWD": 0x10000, "UF_SMARTCARD_REQUIRED": 0x40000,
       "UF_TRUSTED_FOR_DELEGATION": 0x80000, "UF_NOT_DELEGATED": 0x100000,
       "UF_USE_DES_KEY_ONLY": 0x200000, "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION": 0x1000000}
RIDS = {500: "Administrator", 512: "Domain Admins", 513: "Domain Users",
        515: "Domain Computers", 516: "Domain Controllers", 518: "Schema Admins",
        519: "Enterprise Admins", 525: "Protected Users", 544: "Administrators",
        545: "Users", 548: "Account Operators", 549: "Server Operators",
        550: "Print Operators", 551: "Backup Operators"}
PRIV_DOMAIN, PRIV_BUILTIN = {512, 516, 518, 519}, {544, 548, 549, 550, 551}
KRB = {"Client not found in Kerberos database": 6, "Client's credentials have been revoked": 18,
       "Password has expired": 23, "Preauthentication failed": 24, "Clock skew too great": 37}


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ad.load_ad_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ad.AdCase]:
    return ad.generate(ledger)


def _block(prompt: str) -> str:
    m = re.search(r"```\n(.*?)\n```", prompt, re.S)
    assert m
    return m.group(1)


def test_ledger_matches_documented_values(ledger: dict) -> None:
    assert ledger["checks"] and all(ledger["checks"].values())
    assert ledger["uac"] == UAC
    rid_vals = set(ledger["rids"].values())
    assert {500, 512, 513, 515, 516, 518, 519, 525, 544, 545, 548, 549, 550, 551} == rid_vals - {501}
    assert {v["message"]: v["code"] for v in ledger["krb5"].values()} == KRB
    assert ledger["ldap_bit_and_oid"] == "1.2.840.113556.1.4.803"
    assert ledger["clockskew_seconds"] == 300 and ledger["logon_sync_interval_days"] == 14


def test_uac_decoding_and_verdicts(cases: list[ad.AdCase]) -> None:
    risky = {"UF_PASSWD_NOTREQD", "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED", "UF_USE_DES_KEY_ONLY",
             "UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"}
    for c in (c for c in cases if c.kind == "uac"):
        value = int(re.search(r"userAccountControl: (\d+)", c.prompt).group(1))  # type: ignore[union-attr]
        set_flags = {n for n, v in UAC.items() if value & v}
        assert sum(UAC[n] for n in set_flags) == value, c.id  # nothing undecoded
        listed = set(re.findall(r"^- `(UF_\w+)`", c.answer, re.M))
        assert listed == set_flags, c.id
        is_dc = "UF_SERVER_TRUST_ACCOUNT" in set_flags
        flagged = bool(set_flags & risky) or (
            "UF_TRUSTED_FOR_DELEGATION" in set_flags and not is_dc) or (
            "UF_DONT_EXPIRE_PASSWD" in set_flags)
        assert ("**Needs attention:**" in c.answer) == flagged, c.id
        m = re.search(r"\(userAccountControl:1\.2\.840\.113556\.1\.4\.803:=(\d+)\)", c.answer)
        assert bool(m) == flagged, c.id
        if m:
            assert int(m.group(1)) in {UAC[n] for n in set_flags}, c.id
        assert "UF_DONT_REQUIRE_PREAUTH" not in c.answer


def test_sid_identification_and_privilege(cases: list[ad.AdCase]) -> None:
    for c in (c for c in cases if c.kind == "sid"):
        if c.sub == "rid500":
            assert c.prompt.rstrip().endswith("Anything notable?")
            assert re.search(r"-500`", c.prompt) and "built-in Administrator" in c.answer
            continue
        sids = _block(c.prompt).splitlines()
        rids = {(s.startswith("S-1-5-32-"), int(s.rsplit("-", 1)[1])) for s in sids
                if s not in ("S-1-1-0", "S-1-5-11")}
        priv = any((b and r in PRIV_BUILTIN) or (not b and r in PRIV_DOMAIN) for b, r in rids)
        for _builtin, r in rids:
            if r in RIDS:
                assert RIDS[r] in c.answer, (c.id, r)
            else:
                assert f"RID {r}: not well-known" in c.answer, (c.id, r)
        if c.sub == "dc":
            assert c.answer.count("**This is a domain controller.**") == 1
        elif c.sub == "local-admin":
            assert "**Privileged on that machine:**" in c.answer
        else:
            assert ("**Privileged:**" in c.answer) == priv, c.id
            assert ("**Not privileged:**" in c.answer) == (not priv), c.id


def test_kerberos_messages_and_skew(cases: list[ad.AdCase]) -> None:
    for c in (c for c in cases if c.kind == "krb"):
        block = _block(c.prompt)
        m = re.search(r"kinit: (.+) while getting initial credentials", block)
        assert m, c.id
        msg = m.group(1)
        if msg == "Password incorrect":
            assert "-k" not in block  # only printed when kinit prompted for a password
        else:
            assert re.search(rf"\bcode {KRB[msg]}\b", c.answer, re.I), c.id
        if c.sub == "keytab-stale":
            assert "-k -t" in block and msg == "Preauthentication failed"
        dates = re.findall(r"^\w{3} \w{3} \d\d \d\d:\d\d:\d\d UTC \d{4}$", block, re.M)
        if dates:
            cl, dc = (dt.datetime.strptime(d, "%a %b %d %H:%M:%S UTC %Y") for d in dates)
            skew = abs(int((cl - dc).total_seconds()))
            assert f"{skew} seconds" in c.answer, c.id
            if skew > 300:
                assert msg == "Clock skew too great" and "confirmed" in c.answer, c.id
            else:
                assert msg != "Clock skew too great" and "Clock skew too great" in c.answer


def test_group_type_decoding(cases: list[ad.AdCase]) -> None:
    for c in (c for c in cases if c.kind == "group"):
        signed = int(re.search(r"groupType: (-?\d+)", c.prompt).group(1))  # type: ignore[union-attr]
        unsigned = signed & 0xFFFFFFFF
        assert f"0x{unsigned:08X}" in c.answer, c.id
        security = bool(unsigned & 0x80000000)
        verdict = re.search(r"is a ([a-z ]+?) (security|distribution) group\*\*", c.answer)
        assert verdict, c.id
        assert verdict.group(2) == ("security" if security else "distribution"), c.id
        low = unsigned & 0xF
        if low & 0x1:  # builtin groups carry the domain-local bit as well (MS-ADTS, Samba)
            assert low == 0x5 and "CN=Builtin," in c.prompt, c.id
            scope = "builtin local"
        else:
            scope = {2: "global", 4: "domain local", 8: "universal"}[low]
        assert verdict.group(1) == scope, c.id


def test_time_attributes(cases: list[ad.AdCase]) -> None:
    win = dt.datetime(1601, 1, 1)
    for c in (c for c in cases if c.kind == "time"):
        block = _block(c.prompt)
        if c.sub.startswith("exp"):
            v = int(re.search(r"accountExpires: (\d+)", block).group(1))  # type: ignore[union-attr]
            if v in (0, 2**63 - 1):
                assert c.answer.startswith("**Never"), c.id
            else:
                when = win + dt.timedelta(microseconds=v // 10)
                assert when.strftime("**%Y-%m-%d %H:%M:%S UTC.**") in c.answer, c.id
        elif c.sub == "pwd-zero":
            uac = int(re.search(r"userAccountControl: (\d+)", block).group(1))  # type: ignore[union-attr]
            if uac & UAC["UF_DONT_EXPIRE_PASSWD"]:
                assert c.answer.startswith("**No.**"), c.id
            else:
                assert "must change the password at next logon" in c.answer, c.id
        else:
            today = dt.datetime.strptime(re.search(r"Today is (\S+)\.", c.prompt).group(1),  # type: ignore[union-attr]
                                         "%Y-%m-%d")
            sections = dict(re.findall(r"- \*\*(.+?):\*\* (.+)", c.answer))
            for line in block.splitlines()[1:]:
                name, val = line.split(maxsplit=1)
                if val == "(not set)":
                    assert f"`{name}`" in sections.get("No value", ""), c.id
                    continue
                days = (today - (win + dt.timedelta(microseconds=int(val) // 10))).days
                key = ("Inactive for certain" if days > 104 else
                       "Probably inactive — confirm first" if days > 90 else "Active")
                assert f"`{name}` ({days} days)" in sections[key], (c.id, name, days)


def test_reserved_attacks_absent(cases: list[ad.AdCase]) -> None:
    banned = [r"kerberoast", r"as-rep", r"asrep", r"golden", r"silver ticket", r"dcsync",
              r"pass-the-hash", r"pass-the-ticket", r"llmnr", r"responder", r"bloodhound",
              r"gmsa", r"\brelay", r"krbtgt", r"\brc4\b", r"0x17\b", r"dont_req",
              r"pre-?authentication (?:is )?disabled", r"mimikatz", r"\bspn\b"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-ad-")]
    assert len(excluded) == 9 and not ids & set(excluded)
    assert {"train-ad-adcs-esc1", "train-ad-unconstrained-delegation"} <= ids
    fam = build_report(result)["mixture"]["active_directory"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_reversible_flag_is_not_proof_a_reversible_password_exists(cases: list[ad.AdCase],
                                                                   ledger: dict) -> None:
    """The flag takes effect when a password is next set; the attribute can't show when."""
    assert ledger["checks"]["reversible_copy_made_when_password_set"]
    assert ledger["checks"]["gtype_builtin_has_domain_local_bit"]
    assert ledger["checks"]["rdu_is_builtin_in_cn_builtin"]
    flagged = [c for c in cases if c.kind == "uac" and "UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED" in c.answer]
    assert flagged
    for c in flagged:
        assert "is stored with reversible encryption" not in c.answer, c.id
        assert "if it was set after the flag was enabled" in c.answer, c.id


def test_unresolved_domain_sids_are_not_called_groups(cases: list[ad.AdCase], ledger: dict) -> None:
    """A token carries the account's own SID: an unknown domain RID isn't a group by default."""
    assert ledger["checks"]["token_holds_user_sid_and_group_sids"]
    for c in (c for c in cases if c.kind == "sid" and c.sub != "rid500"):
        assert "a group created in this domain" not in c.answer, c.id
        assert "every access token carries the account's own SID" in c.answer, c.id
        assert "one domain-created group" not in c.answer, c.id
