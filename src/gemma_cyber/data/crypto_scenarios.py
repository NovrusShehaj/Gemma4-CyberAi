"""Applied-cryptography scenarios for the sft_v0.3 cryptography family.

Practical verification tasks whose verdicts come from real tools
(data/knowledge/crypto_ledger.json, built by scripts/build_crypto_ledger.py) or from
arithmetic the tests recompute:

* is this TLS certificate acceptable? — `openssl verify -attime -verify_hostname -purpose`
  on certificates made with deliberate defects;
* what does this `gpg --verify` output prove? — trusted key, uncertified key, an impostor
  key with the same user ID, a tampered file, no key;
* does this webhook signature verify? — HMAC-SHA256 over the exact bytes;
* how much entropy does this token or code have, and how long would guessing take?
* what does `sha256sum -c` prove — and what doesn't it?

The benchmarks test textbook concepts (`RESERVED`); none is taught here.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/crypto_ledger.json"

RESERVED: dict[str, str] = {
    "v2 crypto-0101 / 0102 / fund-0103": "salting, unsalted MD5, password-storage algorithms",
    "v2 crypto-0103": "Base64 is an encoding, not encryption",
    "v2 crypto-0104": "ECB mode leaks patterns",
    "v2 crypto-0105 / v3-proto-pfs / v3-fp-tls-privkey": "forward secrecy, ephemeral DH",
    "v2 crypto-0106 / v3-fp-sha-reverse": "hash-function properties, reversing hashes",
    "v2 fund-0106": "signatures give non-repudiation, MACs don't",
    "v2 web-0108": "JWT alg=none",
}


@dataclass
class CryptoCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_crypto_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"crypto ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. certificates
# ----------------------------------------------------------------------------------

#: id -> spec (used by the ledger build); `expect_ok` is what openssl must conclude
#: The time every certificate is checked at, and the default validity windows (UTC).
CERT_TIME = "2026-06-15 12:00:00"
_CA = ("2025-01-01", "2035-01-01")
_LEAF = ("2026-02-01", "2027-02-01")

#: id -> spec (used by the ledger build); `expect_ok` is what openssl must conclude
CERT_SPECS: dict[str, dict[str, Any]] = {
    "ok-01": {"host": "shop.example.com", "sans": ["shop.example.com", "www.shop.example.com"],
              "expect_ok": True},
    "ok-02": {"host": "api.corp.example", "sans": ["api.corp.example"], "key": "ec",
              "expect_ok": True},
    "ok-03": {"host": "portal.example.net", "sans": ["portal.example.net"], "key": "rsa3072",
              "expect_ok": True},
    "wild-ok": {"host": "mail.example.org", "sans": ["*.example.org"], "expect_ok": True},
    "expired-01": {"host": "shop.example.com", "sans": ["shop.example.com"],
                   "leaf": ("2025-12-01", "2026-03-01"), "expect_ok": False},
    "expired-02": {"host": "vpn.example.net", "sans": ["vpn.example.net"],
                   "leaf": ("2026-01-10", "2026-04-10"), "expect_ok": False},
    "notyet": {"host": "pay.example.com", "sans": ["pay.example.com"],
               "leaf": ("2026-09-01", "2027-09-01"), "expect_ok": False},
    "host-01": {"host": "api.example.com", "sans": ["www.example.com", "example.com"],
                "expect_ok": False},
    "host-02": {"host": "intranet.corp.example", "sans": ["wiki.corp.example"],
                "expect_ok": False},
    "wild-deep": {"host": "eu.mail.example.org", "sans": ["*.example.org"], "expect_ok": False},
    "wild-apex": {"host": "example.org", "sans": ["*.example.org"], "expect_ok": False},
    "weak-01": {"host": "legacy.example.com", "sans": ["legacy.example.com"], "key": "rsa1024",
                "expect_ok": False, "handshake": True},
    "weak-02": {"host": "printer.corp.example", "sans": ["printer.corp.example"],
                "key": "rsa1024", "expect_ok": False, "handshake": True},
    "sha1": {"host": "old.example.net", "sans": ["old.example.net"], "md": "sha1",
             "expect_ok": False, "handshake": True},
    "eku-client": {"host": "app.example.com", "sans": ["app.example.com"], "eku": "clientAuth",
                   "expect_ok": False},
    "selfsigned": {"host": "nas.corp.example", "sans": ["nas.corp.example"], "selfsigned": True,
                   "expect_ok": False},
    "untrusted-ca": {"host": "partner.example.com", "sans": ["partner.example.com"],
                     "issuer": "other", "expect_ok": False},
    "expired-ca": {"host": "billing.example.com", "sans": ["billing.example.com"],
                   "ca": ("2025-01-01", "2026-03-01"), "expect_ok": False},
}
for _s in CERT_SPECS.values():
    _s.setdefault("leaf", _LEAF)
    _s.setdefault("ca", _CA)

#: what each defect means, for the answer (keyed by spec id prefix)
CERT_REASON = {
    "expired": "the certificate's validity ended before the time of use",
    "notyet": "the certificate is not valid yet — its start date is still in the future",
    "host": "the hostname isn't in the certificate's subjectAltName list",
    "wild-deep": "a wildcard covers exactly one label: `*.example.org` matches "
                 "`mail.example.org` but not `eu.mail.example.org`",
    "wild-apex": "a wildcard never matches the bare domain: `*.example.org` doesn't cover "
                 "`example.org` itself",
    "weak": "the RSA key is 1024 bits, below the 2048-bit minimum of OpenSSL's security "
            "level 2 — the default for TLS clients on Debian and Ubuntu",
    "sha1": "the certificate is signed with SHA-1, which OpenSSL's security level 2 — the "
            "default for TLS clients on Debian and Ubuntu — no longer accepts",
    "eku-client": "its extended key usage allows only TLS client authentication, not a server",
    "selfsigned": "it is self-signed and not in the client's trust store",
    "untrusted-ca": "it was issued by a CA that isn't in the client's trust store",
    "expired-ca": "the leaf is in date, but the issuing CA's certificate expired",
}


def _cert_case(cid: str, spec: dict[str, Any], e: dict[str, Any], rng: random.Random) -> CryptoCase:
    trust = ("The client's trust store contains `Corp Issuing CA` only."
             if cid != "selfsigned" else "The client's trust store contains `Corp Issuing CA` only.")
    ca_part = ""
    if cid in ("expired-ca", "untrusted-ca") or spec.get("issuer") != "other":
        ca_part = f"\n\nIssuing CA (`Corp Issuing CA`):\n```\n{e['ca_view']}\n```"
    if cid == "selfsigned":
        ca_part = ""
    prompt = (f"Time of use: {e['at']}. A client connects to `https://{spec['host']}/`. "
              f"{trust}\n\nServer certificate:\n```\n{e['view']}\n```{ca_part}\n"
              + _pick(rng, ["Will a correctly validating client accept this certificate? Why?",
                            "Is this certificate valid for this connection?",
                            "Assess this certificate for the connection."]))
    verify = e["verify"]
    cmd = (f"`openssl verify -auth_level 2 -attime {e['attime']} -verify_hostname "
           f"{spec['host']} -purpose sslserver -CAfile corp-ca.pem leaf.pem`")
    if e["ok"]:
        extra = (" The wildcard `*.example.org` covers exactly one label, which "
                 f"`{spec['host'].split('.')[0]}` is." if cid == "wild-ok" else "")
        a = (f"**Yes.** The certificate is in date at {e['at']}, `{spec['host']}` is in its "
             f"subjectAltName, it is issued for server authentication, and it chains to the "
             f"trusted `Corp Issuing CA`.{extra} {cmd} agrees: `{verify.splitlines()[0]}`.\n\n"
             f"**Still needed in production:** a revocation check (OCSP/CRL) — these fields "
             f"can't show revocation.")
    else:
        # longest prefix first: "expired-ca" must not match "expired"
        key = next(k for k in sorted(CERT_REASON, key=len, reverse=True) if cid.startswith(k))
        err = next((ln for ln in verify.splitlines() if ln.startswith("error ") and "depth" in ln),
                   verify.splitlines()[0])
        hs = (f" A handshake with a default `openssl s_client` fails the same way "
              f"(`{e['handshake']}`); note that plain `openssl verify` *without* `-auth_level` "
              f"doesn't apply this policy and would say OK." if e.get("handshake") else "")
        a = (f"**No — {CERT_REASON[key]}.**\n\n{cmd} fails with `{err}`.{hs}\n\n"
             f"**Fix:** "
             + {"expired": "renew and deploy a new certificate; automate renewal so it can't "
                           "lapse again.",
                "notyet": "check the server's and client's clocks; if they are right, the "
                          "certificate was issued with a future start date — wait or reissue.",
                "host": f"issue a certificate whose subjectAltName includes `{spec['host']}`.",
                "wild-deep": f"add `{spec['host']}` (or `*.mail.example.org`) to the "
                             f"subjectAltName.",
                "wild-apex": "add `example.org` itself to the subjectAltName.",
                "weak": f"reissue `{spec['host']}`'s certificate with an RSA key of at least "
                        f"2048 bits (or an EC key).",
                "sha1": "reissue it signed with SHA-256.",
                "eku-client": "issue a certificate with `serverAuth` in extendedKeyUsage.",
                "selfsigned": "use a certificate from a CA the clients trust, or distribute "
                              "this one to the clients' trust stores deliberately.",
                "untrusted-ca": "get a certificate from a trusted CA, or add `Partner Test CA` "
                                "to the trust store only if you have verified it out of band.",
                "expired-ca": "renew the CA certificate (and re-issue or re-chain the leaf); a "
                              "leaf can't outlive the CA that vouches for it."}[key])
    return CryptoCase(f"v3-crypto-cert-{cid}", "cert", cid, prompt, a,
                      {"ok": e["ok"], "host": spec["host"]},
                      "intermediate" if cid.startswith(("ok", "expired", "host")) else "advanced")


# ----------------------------------------------------------------------------------
# 2. GnuPG signatures
# ----------------------------------------------------------------------------------

_GPG_VARIANTS = ["trusted", "uncertified-match", "uncertified-nofp", "impostor", "bad", "nokey",
                 "trusted", "uncertified-match", "impostor", "bad"]
_PROJECTS = ["orbit", "lumen", "quarry", "tessera", "harbor", "nimbus", "vector", "ember",
             "fathom", "cinder"]
#: case id -> (variant, project, file name, signing user ID); one gpg run each
GPG_CASES: dict[str, tuple[str, str, str, str]] = {
    f"{i:02d}-{v}": (v, proj, f"{proj}-{2 + i % 3}.{i}.{(i * 7) % 10}.tar.gz",
                     f"{proj.capitalize()} Release Signing Key <release@{proj}.example>")
    for i, (v, proj) in enumerate(zip(_GPG_VARIANTS, _PROJECTS, strict=True))
}


def _gpg_case(cid: str, G: dict[str, Any], rng: random.Random) -> CryptoCase:
    variant, project, fname, _uid = GPG_CASES[cid]
    pub = G["published_fingerprint"]
    pub_fmt = " ".join(pub[j:j + 4] for j in range(0, 40, 4))
    out = G["output"]
    ctx = (f"You downloaded `{fname}` and `{fname}.asc` for {project}. The project's website "
           f"publishes its signing key fingerprint as `{pub_fmt}`."
           if variant != "uncertified-nofp" else
           f"You downloaded `{fname}` and `{fname}.asc` for {project}, and imported the "
           f"signing key from a keyserver.")
    if variant == "trusted":
        ctx = (f"On {project}'s release machine, after signing `{fname}`, you check the "
               f"signature with the key you generated yourself.")
    prompt = (f"{ctx}\n```\n$ gpg --verify {fname}.asc {fname}\n{out}\n```\n"
              + _pick(rng, ["What does this prove? Is it safe to install?",
                            "Interpret this signature check.",
                            "Can you trust this download?"]))
    shown_fp = re.search(r"Primary key fingerprint: ([0-9A-F ]+)", out)
    fp = shown_fp.group(1).replace(" ", "") if shown_fp else None
    if variant == "trusted":
        a = _pick(rng, [
            f"**A valid signature from a key you trust ultimately** — your own. `Good "
            f"signature` means `{fname}` is exactly what that key signed, and there is no "
            f"warning because the key is yours. This is the expected result before publishing.",
            f"**Good, as expected before release.** The signature over `{fname}` verifies and "
            f"gpg shows `[ultimate]` trust because the signing key is your own — users will "
            f"see the uncertified-key warning instead, so publish the fingerprint alongside "
            f"the release.",
        ])
    elif variant == "uncertified-match":
        a = (f"**Authentic, once you compare fingerprints.** `Good signature` means the file "
             f"wasn't changed since this key signed it. The warning means only that you "
             f"haven't certified the key, so gpg can't tie it to the project. The fingerprint "
             f"gpg prints matches the one the project publishes ({pub_fmt[:24]}…) — that "
             f"comparison is what links the key to the project, so this download is the one "
             f"the project signed.")
    elif variant == "uncertified-nofp":
        a = ("**The file matches this key — but nothing yet says the key is the project's.** "
             "`Good signature` proves integrity against the key you imported; the warning "
             "says the key isn't certified, and a keyserver will hold anyone's key under any "
             "name. Compare the printed `Primary key fingerprint` with one the project "
             "publishes through a separate channel (its website over HTTPS, release notes) "
             "before trusting it.")
    elif variant == "impostor":
        a = (f"**Do not install — it was signed by a different key.** The signature is "
             f"cryptographically good and the user ID looks right, but the fingerprint gpg "
             f"prints ({fp[:16] if fp else '?'}…) is not the project's published fingerprint "
             f"({pub[:16]}…). Anyone can create a key with any name; the fingerprint is the "
             f"identity. Treat the download and the key as malicious and report it.")
    elif variant == "bad":
        a = _pick(rng, [
            f"**Do not install — `{fname}` was modified.** `BAD signature` means the file "
            f"does not match what the key signed: corruption or tampering. Delete it, "
            f"download again from the official source, and verify again.",
            f"**Reject `{fname}`.** gpg found the signature but it doesn't match the file's "
            f"contents (`BAD signature`), so the bytes changed after signing. Fetch a fresh "
            f"copy from {project}'s official source; if it fails again, report it to the "
            f"project.",
        ])
    else:
        a = ("**Unverified — gpg doesn't have the signer's public key.** `Can't check "
             "signature: No public key` proves nothing either way. Get the project's key from "
             "a trustworthy source, check its fingerprint against one the project publishes "
             "separately, import it, then verify again.")
    return CryptoCase(f"v3-crypto-gpg-{cid}", "gpg", variant, prompt, a,
                      {"fingerprint_shown": fp, "published": pub},
                      "advanced" if variant in ("impostor", "uncertified-nofp") else "intermediate")


# ----------------------------------------------------------------------------------
# 3. HMAC webhook signatures
# ----------------------------------------------------------------------------------

def _hmac_specs() -> dict[str, dict[str, Any]]:
    rng = random.Random("sft_v0.3-crypto-hmac")
    out: dict[str, dict[str, Any]] = {}
    plan = ["valid", "reserialized", "wrong-secret", "valid", "reserialized", "prefix",
            "ts-valid", "ts-stale", "wrong-secret"]
    for i, kind in enumerate(plan):
        amount = rng.randint(100, 99999)
        oid = rng.randint(10000, 99999)
        raw = f'{{"event":"payment.completed","order":{oid},"amount":{amount},"currency":"EUR"}}'
        reser = json.dumps(json.loads(raw), indent=None, separators=(", ", ": "), sort_keys=True)
        secret = "whsec_" + "".join(rng.choice("abcdefghijkmnpqrstuvwxyz23456789")
                                    for _ in range(24))
        t = rng.randint(1_780_000_000, 1_790_000_000)
        now = t + (rng.randint(5, 120) if kind != "ts-stale" else rng.randint(900, 7200))
        signed = f"{t}.{raw}" if kind.startswith("ts") else raw
        sent_secret = secret if kind != "wrong-secret" else secret[:-3] + "zzz"
        out[f"{i:02d}-{kind}"] = {"kind": kind, "raw": raw, "reserialized": reser,
                                  "secret": secret, "sent_secret": sent_secret, "t": t,
                                  "now": now, "signed_bytes": signed}
    return out


HMAC_SPECS = _hmac_specs()


def _hmac_case(cid: str, spec: dict[str, Any], e: dict[str, Any], rng: random.Random) -> CryptoCase:
    kind = spec["kind"]
    sig = hmac.new(spec["sent_secret"].encode(), spec["signed_bytes"].encode(),
                   hashlib.sha256).hexdigest()
    header = f"X-Signature: sha256={sig}" if kind == "prefix" else f"X-Signature: {sig}"
    ts_hdr = f"\nX-Timestamp: {spec['t']}" if kind.startswith("ts") else ""
    scheme = ("HMAC-SHA256 of `<X-Timestamp>.<raw body>` with the shared secret, hex-encoded; "
              "reject timestamps more than 300 seconds old"
              if kind.startswith("ts") else "HMAC-SHA256 of the raw request body with the "
                                            "shared secret, hex-encoded")
    body_verified = spec["reserialized"] if kind == "reserialized" else spec["raw"]
    code = ("payload = json.loads(request.body)\nmsg = json.dumps(payload, sort_keys=True, "
            "separators=(', ', ': '))\n" if kind == "reserialized" else "msg = request.body\n")
    prompt = (f"A payment provider signs webhooks: {scheme}. Your secret is `{spec['secret']}`. "
              f"A request arrives at Unix time {spec['now']}:\n```\nPOST /hooks/payments\n"
              f"{header}{ts_hdr}\n\n{spec['raw']}\n```\nYour handler computes:\n```\n{code}"
              f"expected = hmac.new(secret, msg, sha256).hexdigest()\n```\n"
              + _pick(rng, ["Should the handler accept this webhook? Explain.",
                            "Does the signature verify, and is the handler right?",
                            "Walk through verifying this request."]))
    true_over_raw = hmac.new(spec["secret"].encode(), spec["signed_bytes"].encode(),
                             hashlib.sha256).hexdigest()
    if kind == "valid":
        a = (f"**Accept.** HMAC-SHA256 of the raw body with your secret is `{true_over_raw}`, "
             f"which equals the header. Compare with a constant-time function "
             f"(`hmac.compare_digest`), not `==`.")
    elif kind == "prefix":
        a = (f"**Accept — after stripping the `sha256=` prefix.** The header carries the "
             f"algorithm name before the hex digest; the digest part, `{sig[:16]}…`, equals "
             f"HMAC-SHA256 of the raw body (`{true_over_raw[:16]}…`). Comparing the whole header "
             f"value would wrongly reject every request.")
    elif kind == "reserialized":
        bad = hmac.new(spec["secret"].encode(), body_verified.encode(), hashlib.sha256).hexdigest()
        a = (f"**The request is genuine, but this handler will reject it.** It re-serializes "
             f"the JSON before hashing, which changes the bytes (key order and spacing): its "
             f"digest is `{bad[:16]}…`, while the signature `{sig[:16]}…` was made over the "
             f"raw body (HMAC of the raw body: `{true_over_raw[:16]}…` — a match). Always "
             f"compute the HMAC over the exact bytes received, before parsing.")
    elif kind == "wrong-secret":
        a = (f"**Reject.** HMAC-SHA256 of the raw body with your secret is "
             f"`{true_over_raw[:16]}…`, but the header says `{sig[:16]}…`: the request was "
             f"signed with a different secret (or forged). Check whether the provider rotated "
             f"the secret; otherwise treat it as hostile.")
    elif kind == "ts-valid":
        a = (f"**Accept the request — but the handler as written would reject it.** "
             f"HMAC-SHA256 of `{spec['t']}.<body>` is `{true_over_raw[:16]}…`, equal to the "
             f"header, and the timestamp is {spec['now'] - spec['t']} seconds old — within the "
             f"300-second window. The handler hashes the body alone; it must hash "
             f"`<X-Timestamp>.<raw body>`, as the provider's scheme says.")
    else:
        a = (f"**Reject.** The signature over `{spec['t']}.<body>` is valid, but the timestamp "
             f"is {spec['now'] - spec['t']} seconds old, beyond the 300-second window: this "
             f"looks like a replay of an old, genuine request. That window is the point of "
             f"signing the timestamp.")
    return CryptoCase(f"v3-crypto-hmac-{cid}", "hmac", kind, prompt, a,
                      {"accept": kind in ("valid", "prefix", "ts-valid")}, "advanced")


# ----------------------------------------------------------------------------------
# 4. entropy and guessing
# ----------------------------------------------------------------------------------

#: (id, description, alphabet size or None, length, guess rate per second, setting)
ENTROPY_PLAN: list[tuple[str, str, int | None, int, float, str]] = [
    ("otp6", "a 6-digit one-time code, valid for 5 minutes, 5 attempts allowed", 10, 6, 0, "online"),
    ("lower8", "8 random lowercase letters, attacked offline at 10 billion guesses/s", 26, 8, 1e10, "offline"),
    ("hex32", "a reset token of 32 random hex characters", 16, 32, 1e10, "offline"),
    ("alnum6", "a 6-character invite code from [A-Za-z0-9], online at 100 guesses/s", 62, 6, 100, "online"),
    ("words4", "4 words chosen at random from a 2,048-word list", 2048, 4, 1e10, "offline"),
    ("pin4", "a 4-digit PIN with 10 attempts before lockout", 10, 4, 0, "online"),
    ("alnum20", "a 20-character API key from [A-Za-z0-9]", 62, 20, 1e12, "offline"),
    ("time-seed", "a token generated by seeding a PRNG with the current Unix second, issued "
                  "sometime in the last 24 hours", None, 86400, 1e6, "offline"),
    ("human8", "an 8-character password the user chose, with at least one upper-case letter "
               "and one digit", None, 0, 0, "human"),
]


def _entropy_case(i: int, item: tuple[str, str, int | None, int, float, str],
                  rng: random.Random) -> CryptoCase:
    cid, desc, alpha, length, rate, setting = item
    q = f"How strong is {desc}?"
    if setting == "human":
        a = ("**It can't be computed from the rules.** Entropy formulas assume each character "
             "is chosen uniformly at random. People don't choose that way — `Password1` "
             "satisfies both rules — so the real strength depends on how likely the actual "
             "choice is to appear in a cracking wordlist. Check candidates against breached-"
             "password lists and prefer length (a passphrase) over composition rules.")
        return CryptoCase(f"v3-crypto-entropy-{cid}", "entropy", cid, q, a, {}, "advanced")
    if alpha is None:  # seeded by the time
        space = length
        bits = math.log2(space)
        secs = space / rate
        a = (f"**About {bits:.1f} bits — weak, whatever its length looks like.** If the seed is "
             f"the Unix second, the token can only be one of the {space:,} values the PRNG "
             f"produces for the seconds in that day. Try each seed: at {rate:,.0f} tries per "
             f"second that takes {secs:.2f} seconds. Generate tokens from the operating "
             f"system's CSPRNG (`secrets.token_hex(16)` in Python) instead.")
        return CryptoCase(f"v3-crypto-entropy-{cid}", "entropy", cid, q, a,
                          {"bits": round(bits, 1)}, "advanced")
    space = alpha ** length
    bits = length * math.log2(alpha)
    head = (f"{alpha}^{length} = {space:,} possibilities, i.e. {length} × log2({alpha}) = "
            f"**{bits:.1f} bits**.")
    if cid in ("otp6", "pin4"):
        attempts = 5 if cid == "otp6" else 10
        p = attempts / space
        a = (f"{head} Online with {attempts} attempts, an attacker succeeds with probability "
             f"{attempts}/{space:,} = {p:.4%} per code — fine, *because* attempts are limited. "
             f"The small space is only safe with that limit (and short validity); never let "
             f"such a code be checked offline or without lockout.")
    else:
        half = space / 2 / rate
        if half < 60:
            t = f"{half:.1f} seconds"
        elif half < 86400 * 365:
            t = f"{half / 3600:,.1f} hours" if half < 86400 * 3 else f"{half / 86400:,.0f} days"
        else:
            years = half / (86400 * 365)
            t = f"about 10^{math.log10(years):.0f} years" if years > 1e6 else f"{years:,.0f} years"
        verdict = ("**Weak**" if bits < 50 else "**Adequate**" if bits < 100 else "**Strong**")
        if setting == "online" and bits < 50:
            # The verdict follows the computed time for the attack the question describes.
            a = (f"{head} At {rate:,.0f} guesses per second, half the space takes {t} on "
                 f"average. **Adequate only while that rate limit holds** — against one source "
                 f"at that rate it lasts; but the space is small, so if guesses can be spread "
                 f"over many sources, or a code can be tested offline, it falls quickly.")
            return CryptoCase(f"v3-crypto-entropy-{cid}", "entropy", cid, q, a,
                              {"bits": round(bits, 1)}, "intermediate")
        a = (f"{head} At {rate:,.0f} guesses per second, half the space takes {t} on average. "
             f"{verdict} for this use — "
             + ("it falls quickly if anyone can test guesses offline." if bits < 50 else
                "fine for most uses, but a longer value costs nothing." if bits < 100 else
                "out of reach of brute force, provided it really comes from a CSPRNG."))
    return CryptoCase(f"v3-crypto-entropy-{cid}", "entropy", cid, q, a, {"bits": round(bits, 1)},
                      "intermediate")


# ----------------------------------------------------------------------------------
# 5. checksums
# ----------------------------------------------------------------------------------

SUM_SPECS: dict[str, dict[str, Any]] = {
    "ok-01": {"file": "app-2.4.1.tar.gz", "sums": "SHA256SUMS", "expect_ok": True},
    "ok-02": {"file": "agent-7.0.0.deb", "sums": "SHA256SUMS", "expect_ok": True},
    "bad-01": {"file": "app-2.4.1.tar.gz", "sums": "SHA256SUMS", "tamper": True, "expect_ok": False},
    "bad-02": {"file": "firmware-1.9.bin", "sums": "SHA256SUMS", "tamper": True, "expect_ok": False},
    "same-server-01": {"file": "installer-3.2.exe", "sums": "SHA256SUMS", "expect_ok": True},
    "same-server-02": {"file": "plugin-0.9.zip.sig.tgz", "sums": "SHA256SUMS", "expect_ok": True},
    "algo": {"file": "tool-1.1.tar.gz", "sums": "SHA1SUMS", "algo": "sha1", "expect_ok": False},
}


def _sum_case(cid: str, spec: dict[str, Any], e: dict[str, Any], rng: random.Random) -> CryptoCase:
    same = cid.startswith("same-server")
    ctx = (f"You downloaded `{spec['file']}` and `{spec['sums']}` from the same mirror."
           if not same else
           f"`{spec['file']}` and `{spec['sums']}` were both downloaded from the project's "
           f"download server, which was reported compromised last week.")
    prompt = (f"{ctx}\n```\n$ sha256sum -c {spec['sums']}\n{e['output']}\n```\n"
              + ("Does this prove the file is authentic?" if same else
                 _pick(rng, ["What does this result mean?", "Is the download intact?"])))
    if cid == "algo":
        a = (f"**Nothing was checked.** `{spec['sums']}` holds a 40-hex-character SHA-1 digest, "
             f"so `sha256sum` finds no lines in its format. Use the matching tool "
             f"(`sha1sum -c`) — and since SHA-1 is deprecated, ask for a SHA-256 list or, "
             f"better, a signed one.")
    elif not e["output"].endswith("OK"):
        a = _pick(rng, [
            f"**`{spec['file']}` does not match the published checksum** (`FAILED`): it is "
            f"corrupted or was modified. Delete it, download again, and check again; if it "
            f"fails again from the official source, report it.",
            f"**Don't use `{spec['file']}`.** Its SHA-256 digest differs from the one in "
            f"`{spec['sums']}` — the file changed in transit or on the mirror. Download it "
            f"again (preferably from the primary site) and re-check.",
        ])
    elif same:
        a = _pick(rng, [
            f"**No — only that `{spec['file']}` matches the list next to it.** Both came from "
            f"the same server; an attacker who can replace the file can replace "
            f"`{spec['sums']}` too. A checksum proves integrity against a reference you trust; "
            f"it is authenticity only if the reference comes from somewhere the attacker "
            f"doesn't control — e.g. a GPG-signed checksum list verified against the "
            f"project's key.",
            f"**No.** `OK` says `{spec['file']}` matches `{spec['sums']}` — but whoever "
            f"controlled the compromised server could have replaced both together. Get the "
            f"checksum (or better, a signature) from a source the attacker couldn't change, "
            f"such as the project's signed release announcement.",
        ])
    else:
        a = (f"**Intact.** `{spec['file']}: OK` means its SHA-256 digest equals the one in "
             f"`{spec['sums']}`, so it wasn't corrupted in transfer. That is as trustworthy as "
             f"the checksum list itself — prefer a signed list from the project.")
    return CryptoCase(f"v3-crypto-sum-{cid}", "sum", cid, prompt, a, {},
                      "advanced" if same else "intro" if cid.startswith("ok") else "intermediate")


def generate(ledger: dict[str, Any]) -> list[CryptoCase]:
    cases = []
    for cid, spec in CERT_SPECS.items():
        cases.append(_cert_case(cid, spec, ledger["certs"][cid], random.Random(f"crypto-cert-{cid}")))
    for cid in GPG_CASES:
        cases.append(_gpg_case(cid, ledger["gpg"][cid], random.Random(f"crypto-gpg-{cid}")))
    for cid, spec in HMAC_SPECS.items():
        e = ledger["hmac"][cid]
        if not e["agree"]:
            raise ValueError(f"{cid}: Python and openssl HMACs disagree")
        cases.append(_hmac_case(cid, spec, e, random.Random(f"crypto-hmac-{cid}")))
    for i, item in enumerate(ENTROPY_PLAN):
        cases.append(_entropy_case(i, item, random.Random(f"crypto-entropy-{i}")))
    for cid, spec in SUM_SPECS.items():
        cases.append(_sum_case(cid, spec, ledger["sums"][cid], random.Random(f"crypto-sum-{cid}")))
    return cases
