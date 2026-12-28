"""The sft_v0.3 cryptography family: every verdict re-derived from the evidence shown.

Certificates: the defect is recomputed from the displayed fields (dates against the time
of use, an independent wildcard matcher over the SANs, key size, signature algorithm, EKU,
issuer) and must agree with both the answer and `openssl verify`. GnuPG: the verdict
follows the output and a fingerprint comparison. HMAC: recomputed from the values in the
prompt. Entropy: recomputed from the plan. Checksums: follow `sha256sum -c`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import math
import re

import pytest

from gemma_cyber.data import crypto_scenarios as cs
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3

EXPECTED_ERROR = {"expired": (10, 0), "notyet": (9, 0), "host": (62, 0), "wild-deep": (62, 0),
                  "wild-apex": (62, 0), "weak": (66, 0), "sha1": (68, 0), "eku-client": (26, 0),
                  "selfsigned": (18, 0), "untrusted-ca": (20, 0), "expired-ca": (10, 1)}


@pytest.fixture(scope="module")
def ledger() -> dict:
    return cs.load_crypto_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[cs.CryptoCase]:
    return cs.generate(ledger)


def _blocks(prompt: str) -> list[str]:
    return re.findall(r"```\n(.*?)\n```", prompt, re.S)


def _matches(host: str, pattern: str) -> bool:
    """RFC 6125-style: a wildcard only as the whole left-most label, covering one label."""
    if not pattern.startswith("*."):
        return host.lower() == pattern.lower()
    rest = pattern[2:].lower()
    labels = host.lower().split(".", 1)
    return len(labels) == 2 and labels[1] == rest and labels[0] != ""


def _date(view: str, field: str) -> dt.datetime:
    raw = re.search(rf"{field}=(.+)", view).group(1).strip()  # type: ignore[union-attr]
    return dt.datetime.strptime(raw, "%b %d %H:%M:%S %Y GMT")


# -- ledger ------------------------------------------------------------------------------

def test_ledger_outcomes(ledger: dict) -> None:
    assert ledger["checks"] and all(ledger["checks"].values())
    for cid, spec in cs.CERT_SPECS.items():
        e = ledger["certs"][cid]
        assert e["ok"] == spec["expect_ok"], cid
        key = next((k for k in sorted(EXPECTED_ERROR, key=len, reverse=True)
                    if cid.startswith(k)), None)
        if key:
            code, depth = EXPECTED_ERROR[key]
            assert f"error {code} at {depth} depth lookup" in e["verify"], (cid, e["verify"])
        if spec.get("handshake"):
            assert e["plain_verify_ok"] and e["handshake"] != "handshake succeeded", cid


# -- certificates ----------------------------------------------------------------------

def test_cert_defects_recomputed_from_fields(cases: list[cs.CryptoCase], ledger: dict) -> None:
    when = dt.datetime.strptime(cs.CERT_TIME, "%Y-%m-%d %H:%M:%S")
    for c in (c for c in cases if c.kind == "cert"):
        leaf = _blocks(c.prompt)[0]
        host = c.facts["host"]
        sans = re.findall(r"DNS:([^,\s]+)", leaf)
        defects = set()
        if _date(leaf, "notAfter") < when:
            defects.add("expired")
        if _date(leaf, "notBefore") > when:
            defects.add("notyet")
        if not any(_matches(host, s) for s in sans):
            defects.add("host")
        bits = re.search(r"Public-Key: \((\d+) bit\)", leaf)
        if bits and "rsaEncryption" in leaf and int(bits.group(1)) < 2048:
            defects.add("weak")
        if re.search(r"Signature Algorithm: sha1With", leaf):
            defects.add("sha1")
        if "TLS Web Server Authentication" not in leaf:
            defects.add("eku")
        subj = re.search(r"subject=(.+)", leaf).group(1)  # type: ignore[union-attr]
        issuer = re.search(r"issuer=(.+)", leaf).group(1)  # type: ignore[union-attr]
        if subj == issuer:
            defects.add("selfsigned")
        elif "Corp Issuing CA" not in issuer:
            defects.add("untrusted")
        if len(_blocks(c.prompt)) > 1 and _date(_blocks(c.prompt)[1], "notAfter") < when:
            defects.add("ca-expired")
        accepted = not defects
        assert accepted == ledger["certs"][c.sub]["ok"], (c.id, defects)
        assert c.answer.startswith("**Yes.**" if accepted else "**No —"), c.id
        if not accepted:
            err = next(ln for ln in ledger["certs"][c.sub]["verify"].splitlines()
                       if ln.startswith("error "))
            assert f"`{err}`" in c.answer, c.id
            # the stated reason must be the defect recomputed from the fields
            reason = c.answer.split("**", 2)[1]
            want: dict[str, tuple[str, ...]] = {
                "expired": ("validity ended",), "notyet": ("not valid yet",),
                "host": ("hostname", "wildcard"), "weak": ("1024 bits",), "sha1": ("SHA-1",),
                "eku": ("client authentication",), "selfsigned": ("self-signed",),
                "untrusted": ("isn't in the client's trust store",),
                "ca-expired": ("issuing CA's certificate expired",)}
            for d in defects:
                assert any(p in reason for p in want[d]), (c.id, d, reason)


# -- GnuPG -----------------------------------------------------------------------------

def test_gpg_verdicts(cases: list[cs.CryptoCase]) -> None:
    for c in (c for c in cases if c.kind == "gpg"):
        out = _blocks(c.prompt)[0]
        pub = re.search(r"fingerprint as `([0-9A-F ]+)`", c.prompt)
        shown = re.search(r"Primary key fingerprint: ([0-9A-F ]+)", out)
        if "BAD signature" in out:
            assert re.match(r"\*\*(Do not install|Reject)", c.answer), c.id
        elif "No public key" in out:
            assert c.answer.startswith("**Unverified"), c.id
        elif "[ultimate]" in out:
            assert "WARNING" not in out and "ultimate" in c.answer.lower(), c.id
        else:
            assert "Good signature" in out and "not certified" in out, c.id
            if pub is None:
                assert "nothing yet says the key is the project's" in c.answer, c.id
            elif shown and shown.group(1).replace(" ", "") == pub.group(1).replace(" ", ""):
                assert c.answer.startswith("**Authentic"), c.id
            else:
                assert c.answer.startswith("**Do not install — it was signed by a different key"), c.id


# -- HMAC ------------------------------------------------------------------------------

def test_hmac_recomputed(cases: list[cs.CryptoCase]) -> None:
    for c in (c for c in cases if c.kind == "hmac"):
        secret = re.search(r"Your secret is `([^`]+)`", c.prompt).group(1)  # type: ignore[union-attr]
        now = int(re.search(r"Unix time (\d+)", c.prompt).group(1))  # type: ignore[union-attr]
        req = _blocks(c.prompt)[0]
        sig = re.search(r"X-Signature: (?:sha256=)?([0-9a-f]{64})", req).group(1)  # type: ignore[union-attr]
        body = req.strip().splitlines()[-1]
        t = re.search(r"X-Timestamp: (\d+)", req)
        signed = f"{t.group(1)}.{body}" if t else body
        good = hmac.compare_digest(sig, hmac.new(secret.encode(), signed.encode(),
                                                 hashlib.sha256).hexdigest())
        fresh = t is None or now - int(t.group(1)) <= 300
        accept = good and fresh
        if c.sub == "reserialized":
            assert good and c.answer.startswith("**The request is genuine, but this handler"), c.id
        else:
            assert c.answer.startswith("**Accept") == accept, c.id
            assert c.answer.startswith("**Reject") == (not accept), c.id


# -- entropy ---------------------------------------------------------------------------

def test_entropy_arithmetic(cases: list[cs.CryptoCase]) -> None:
    by_id = {c.sub: c for c in cases if c.kind == "entropy"}
    for cid, _desc, alpha, length, _rate, setting in cs.ENTROPY_PLAN:
        c = by_id[cid]
        if setting == "human":
            assert "can't be computed" in c.answer and "bits" not in c.answer
        elif alpha is None:
            assert f"About {math.log2(length):.1f} bits" in c.answer
        else:
            assert f"**{length * math.log2(alpha):.1f} bits**" in c.answer, cid
            assert f"{alpha ** length:,} possibilities" in c.answer, cid


# -- checksums -------------------------------------------------------------------------

def test_checksum_verdicts(cases: list[cs.CryptoCase]) -> None:
    for c in (c for c in cases if c.kind == "sum"):
        out = _blocks(c.prompt)[0]
        if "no properly formatted" in out:
            assert c.answer.startswith("**Nothing was checked."), c.id
        elif "FAILED" in out:
            assert "FAILED" in c.answer or "differs" in c.answer, c.id
            assert not c.answer.startswith("**Intact"), c.id
        elif "compromised" in c.prompt:
            assert c.answer.startswith("**No"), c.id
        else:
            assert out.endswith("OK") and c.answer.startswith("**Intact."), c.id


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[cs.CryptoCase]) -> None:
    banned = [r"base ?64", r"\becb\b", r"forward secrecy", r"ephemeral", r"\bsalt",
              r"bcrypt", r"argon", r"scrypt", r"rainbow", r"one-way", r"collision",
              r"repudiation", r"\bmd5\b", r"\bjwt\b", r"alg.?none"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = ["train-fund-pfs", "train-fund-salting-passwords", "train-fund-password-storage",
                "train-fund-hash-vs-encrypt"]
    assert all(k in _V2_CONCEPT_OVERLAP for k in excluded) and not ids & set(excluded)
    fam = build_report(result)["mixture"]["cryptography"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)
