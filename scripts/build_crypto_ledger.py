#!/usr/bin/env python
"""Create the cryptography family's artifacts and record what the real tools say.

    python scripts/build_crypto_ledger.py

Needs OpenSSL 3, GnuPG 2 and coreutils (Ubuntu 24.04); no network. Writes
data/knowledge/crypto_ledger.json. Each verdict an answer gives comes from a tool here:

* certificates — a local CA and leaf certificates with deliberate defects; the verdict is
  `openssl verify -attime T -verify_hostname H -purpose sslserver` at a fixed time T;
* GnuPG — keys in throwaway keyrings, detached signatures, `gpg --verify` output for a
  trusted key, an uncertified key, an impostor key with the same user ID, a tampered file
  and a missing key;
* checksums — `sha256sum -c` output for intact, tampered and mismatched-algorithm files;
* HMAC — Python's hmac cross-checked with `openssl dgst -sha256 -hmac`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import crypto_scenarios as cs  # noqa: E402

OUT = ROOT / "data/knowledge/crypto_ledger.json"


def sh(cmd: list[str], cwd: Path, env: dict[str, str] | None = None,
       stdin: bytes | None = None) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, input=stdin, timeout=300,  # noqa: S603
                       check=False, env={**os.environ, **(env or {})})
    return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")


def ts(text: str) -> dt.datetime:
    return dt.datetime.strptime(text.strip(), "%b %d %H:%M:%S %Y GMT")


# -- certificates -------------------------------------------------------------------------

def _day(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=dt.UTC)


def _key(kind: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    bits = {"rsa1024": 1024, "rsa3072": 3072}.get(kind, 2048)
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _write(d: Path, name: str, cert: Any, key: Any) -> None:
    from cryptography.hazmat.primitives import serialization
    (d / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / f"{name}.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))


def _build(subject_cn: str, key: Any, issuer_cn: str, issuer_key: Any, window: tuple[str, str],
           *, ca: bool, sans: list[str] | None = None, eku: str = "serverAuth") -> Any:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def name(cn: str, org: bool) -> x509.Name:
        attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
        if org:
            attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Corp Example"))
        return x509.Name(attrs)
    self_signed = issuer_cn == subject_cn
    # CAs carry O=Corp Example; a leaf's issuer must be exactly its CA's subject
    issuer = name(subject_cn, ca) if self_signed else name(issuer_cn, True)
    b = (x509.CertificateBuilder().subject_name(name(subject_cn, ca)).issuer_name(issuer)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(_day(window[0])).not_valid_after(_day(window[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False,
                                          key_agreement=False, key_cert_sign=True, crl_sign=True,
                                          encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans or []]),
                            critical=False)
        oid = {"serverAuth": ExtendedKeyUsageOID.SERVER_AUTH,
               "clientAuth": ExtendedKeyUsageOID.CLIENT_AUTH}[eku]
        b = b.add_extension(x509.ExtendedKeyUsage([oid]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())  # SHA-1 leaves are signed by `openssl ca`


def cert_view(d: Path, pem: str) -> str:
    _, head = sh(["openssl", "x509", "-in", pem, "-noout", "-subject", "-issuer", "-startdate",
                  "-enddate", "-ext", "subjectAltName,extendedKeyUsage,basicConstraints",
                  "-nameopt", "oneline"], d)
    _, text = sh(["openssl", "x509", "-in", pem, "-noout", "-text"], d)
    extra = []
    for pat in (r"Public Key Algorithm: .+", r"Public-Key: \(\d+ bit\)", r"Signature Algorithm: .+"):
        m = re.search(pat, text)
        if m:
            extra.append(m.group(0).strip())
    return head.strip() + "\n" + "\n".join(extra)


def handshake(d: Path, host: str, port: int) -> str:
    """A real TLS handshake: lenient server (so it loads the weak cert), default client."""
    server = subprocess.Popen(  # noqa: S603
        ["openssl", "s_server", "-accept", str(port), "-cert", "leaf.pem", "-key", "leaf.key",
         "-cipher", "DEFAULT@SECLEVEL=0", "-www", "-quiet"], cwd=d,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import time
        time.sleep(1)
        _, out = sh(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", host,
                     "-CAfile", "ca.pem", "-verify_return_error", "-verify_hostname", host], d,
                    stdin=b"")
    finally:
        server.terminate()
        server.wait(timeout=10)
    m = re.search(r"Verification error: (.+)", out) or re.search(r"verify error:num=\d+:(.+)", out)
    return m.group(1).strip() if m else "handshake succeeded"


def sha1_sign(d: Path, spec: dict[str, Any]) -> None:
    """Re-sign leaf.pem's key with SHA-1 via `openssl ca`, keeping the spec's dates."""
    (d / "index.txt").write_text("")
    (d / "serial").write_text("1000\n")
    (d / "newcerts").mkdir()
    (d / "ca.cnf").write_text(
        "[ca]\ndefault_ca = c\n[c]\ndir = .\ndatabase = index.txt\nserial = serial\n"
        "new_certs_dir = newcerts\ncertificate = ca.pem\nprivate_key = ca.key\n"
        "policy = p\nunique_subject = no\n[p]\ncommonName = supplied\n")
    (d / "leaf.ext").write_text(
        "subjectAltName=" + ",".join(f"DNS:{s}" for s in spec["sans"])
        + "\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
    sh(["openssl", "req", "-new", "-key", "leaf.key", "-subj", f"/CN={spec['sans'][0]}",
        "-out", "leaf.csr"], d)
    start, end = (s.replace("-", "") + "000000Z" for s in spec["leaf"])
    sh(["openssl", "ca", "-batch", "-config", "ca.cnf", "-md", "sha1", "-startdate", start,
        "-enddate", end, "-in", "leaf.csr", "-out", "leaf.pem", "-extfile", "leaf.ext",
        "-notext"], d)


def certificates(work: Path) -> dict[str, Any]:
    at = int(dt.datetime.strptime(cs.CERT_TIME, "%Y-%m-%d %H:%M:%S").replace(
        tzinfo=dt.UTC).timestamp())
    out: dict[str, Any] = {}
    for n, (cid, spec) in enumerate(cs.CERT_SPECS.items()):
        d = work / cid
        d.mkdir()
        ca_key = _key("rsa")
        ca = _build("Corp Issuing CA", ca_key, "Corp Issuing CA", ca_key, spec["ca"], ca=True)
        _write(d, "ca", ca, ca_key)
        leaf_key = _key(spec.get("key", "rsa"))
        if spec.get("selfsigned"):
            leaf = _build(spec["sans"][0], leaf_key, spec["sans"][0], leaf_key, spec["leaf"],
                          ca=False, sans=spec["sans"])
        elif spec.get("issuer") == "other":
            other_key = _key("rsa")
            leaf = _build(spec["sans"][0], leaf_key, "Partner Test CA", other_key, spec["leaf"],
                          ca=False, sans=spec["sans"])
        elif spec.get("md") == "sha1":  # cryptography refuses SHA-1; openssl ca still signs it
            leaf = None
            _write(d, "leaf", _build(spec["sans"][0], leaf_key, "Corp Issuing CA", ca_key,
                                     spec["leaf"], ca=False, sans=spec["sans"]), leaf_key)
            sha1_sign(d, spec)
        else:
            leaf = _build(spec["sans"][0], leaf_key, "Corp Issuing CA", ca_key, spec["leaf"],
                          ca=False, sans=spec["sans"], eku=spec.get("eku", "serverAuth"))
        if leaf is not None:
            _write(d, "leaf", leaf, leaf_key)
        rc, verify = sh(["openssl", "verify", "-auth_level", "2", "-attime", str(at),
                         "-verify_hostname", spec["host"], "-purpose", "sslserver", "-CAfile",
                         "ca.pem", "leaf.pem"], d)
        rc0, _ = sh(["openssl", "verify", "-attime", str(at), "-verify_hostname", spec["host"],
                     "-purpose", "sslserver", "-CAfile", "ca.pem", "leaf.pem"], d)
        entry = {"view": cert_view(d, "leaf.pem"), "ca_view": cert_view(d, "ca.pem"),
                 "at": cs.CERT_TIME + " UTC", "attime": at, "verify_rc": rc,
                 "verify": verify.strip(), "ok": rc == 0,
                 "plain_verify_ok": rc0 == 0}
        if spec.get("handshake"):
            entry["handshake"] = handshake(d, spec["host"], 48600 + n)
        out[cid] = entry
    return out


# -- GnuPG --------------------------------------------------------------------------------

UID = "Release Signing Key <release@project.example>"


def gpg(home: Path, *args: str, stdin: bytes | None = None) -> tuple[int, str]:
    return sh(["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "",
               *args], home.parent, env={"GNUPGHOME": str(home)}, stdin=stdin)


def new_home(base: Path, name: str) -> Path:
    h = base / name
    h.mkdir(mode=0o700)
    return h


def fingerprint(home: Path) -> str:
    _, out = gpg(home, "--with-colons", "--fingerprint")
    return next(ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr:"))


def clean(out: str) -> str:
    keep = [ln for ln in out.splitlines()
            if not re.search(r"keybox|trustdb|created|marked as ultimately|checking the trustdb"
                             r"|depth: |next trustdb|marginals needed", ln)]
    return "\n".join(keep).strip()


def gpg_case(base: Path, variant: str, fname: str, uid: str) -> dict[str, Any]:
    a, b = new_home(base, "signer"), new_home(base, "impostor")
    for h in (a, b):
        gpg(h, "--quick-gen-key", uid, "ed25519", "sign", "2y")
    fa, fb = fingerprint(a), fingerprint(b)
    data = base / fname
    data.write_bytes(hashlib.sha256(fname.encode()).digest() * 512)
    sig = base / f"{fname}.asc"
    signer, signer_fp = (b, fb) if variant == "impostor" else (a, fa)
    gpg(signer, "--yes", "--local-user", signer_fp, "--armor", "--detach-sign", "-o", str(sig),
        str(data))
    if variant == "trusted":
        home = a
    else:
        home = new_home(base, "verifier")
        if variant != "nokey":
            _, pub = gpg(signer, "--armor", "--export", signer_fp)
            gpg(home, "--import", stdin=pub.encode())
    if variant == "bad":
        data.write_bytes(data.read_bytes()[:-1] + b"\x00")
    rc, out = gpg(home, "--verify", str(sig), str(data))
    return {"published_fingerprint": fa, "signer_fingerprint": signer_fp, "rc": rc,
            "output": clean(out).replace(str(base) + "/", "")}


def gpg_cases(work: Path) -> dict[str, Any]:
    res: dict[str, Any] = {}
    for cid, (variant, _proj, fname, uid) in cs.GPG_CASES.items():
        base = work / f"gpg-{cid}"
        base.mkdir()
        res[cid] = gpg_case(base, variant, fname, uid)
    return res


# -- checksums ----------------------------------------------------------------------------

def checksum_cases(work: Path) -> dict[str, Any]:
    d = work / "sums"
    d.mkdir()
    res: dict[str, Any] = {}
    for cid, spec in cs.SUM_SPECS.items():
        sub = d / cid
        sub.mkdir()
        f = sub / spec["file"]
        f.write_bytes(hashlib.sha256(cid.encode()).digest() * 256)
        algo = spec.get("algo", "sha256")
        digest = hashlib.new(algo, f.read_bytes()).hexdigest()
        (sub / spec["sums"]).write_text(f"{digest}  {spec['file']}\n")
        if spec.get("tamper"):
            f.write_bytes(f.read_bytes()[:-1] + b"!")
        rc, out = sh(["sha256sum", "-c", spec["sums"]], sub)
        res[cid] = {"rc": rc, "output": out.strip(), "sums_line": f"{digest}  {spec['file']}"}
    return res


# -- HMAC ---------------------------------------------------------------------------------

def hmac_cases(work: Path) -> dict[str, Any]:
    res: dict[str, Any] = {}
    for cid, spec in cs.HMAC_SPECS.items():
        signed = spec["signed_bytes"].encode()
        py = hmac.new(spec["secret"].encode(), signed, hashlib.sha256).hexdigest()
        _, out = sh(["openssl", "dgst", "-sha256", "-hmac", spec["secret"]], work, stdin=signed)
        ossl = out.strip().split("= ")[-1]
        res[cid] = {"python": py, "openssl": ossl, "agree": py == ossl}
    return res


def gpg_expected(variant: str, r: dict[str, Any]) -> bool:
    out = r["output"]
    if variant == "trusted":
        return "Good signature" in out and "WARNING" not in out and r["rc"] == 0
    if variant.startswith("uncertified"):
        return ("Good signature" in out and "not certified with a trusted signature" in out
                and r["signer_fingerprint"] == r["published_fingerprint"])
    if variant == "impostor":
        return "Good signature" in out and r["signer_fingerprint"] != r["published_fingerprint"]
    if variant == "bad":
        return "BAD signature" in out and r["rc"] != 0
    return "No public key" in out and r["rc"] != 0


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        certs = certificates(work)
        gpgres = gpg_cases(work)
        sums = checksum_cases(work)
        macs = hmac_cases(work)
    _, ov = sh(["openssl", "version"], ROOT)
    _, gv = sh(["gpg", "--version"], ROOT)
    import ssl
    checks = {
        "default_security_level_2": ssl.create_default_context().security_level == 2,
        "weak_rejected_by_default_client": all(
            certs[c]["handshake"] != "handshake succeeded" and certs[c]["plain_verify_ok"]
            for c, spec in cs.CERT_SPECS.items() if spec.get("handshake")),
        "certs_expected": all((certs[c]["ok"]) == spec["expect_ok"]
                              for c, spec in cs.CERT_SPECS.items()),
        "gpg_outcomes": all(gpg_expected(cs.GPG_CASES[c][0], r) for c, r in gpgres.items()),
        "sums_expected": all(("OK" in sums[c]["output"].split(": ")[-1]) == spec["expect_ok"]
                             for c, spec in cs.SUM_SPECS.items() if "algo" not in spec),
        "hmac_agree": all(m["agree"] for m in macs.values()),
    }
    ledger = {"schema": "gemma-cyber/crypto-ledger@1", "retrieved": dt.date.today().isoformat(),
              "tools": {"openssl": ov.strip(), "gpg": gv.splitlines()[0]}, "checks": checks,
              "certs": certs, "gpg": gpgres, "sums": sums, "hmac": macs}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    bad += [c for c, spec in cs.CERT_SPECS.items() if certs[c]["ok"] != spec["expect_ok"]]
    print(f"wrote {OUT}: {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    for c in cs.CERT_SPECS:
        err = [ln for ln in certs[c]["verify"].splitlines() if ln.startswith("error ")]
        print(f"  {c:14s} rc={certs[c]['verify_rc']} | {(err or certs[c]['verify'].splitlines())[0][:80]}"
              + (f" | handshake: {certs[c]['handshake']}" if "handshake" in certs[c] else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
