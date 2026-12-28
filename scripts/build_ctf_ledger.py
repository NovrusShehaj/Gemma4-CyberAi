#!/usr/bin/env python
"""Create every CTF-family artifact, run the real tools on it, record the results.

    python scripts/build_ctf_ledger.py

Needs (Ubuntu 24.04): coreutils (od, base32, tr, date), file, gzip, bzip2, xz, tar,
binutils (strings), openssl, perl, hashcat, plus network access to
raw.githubusercontent.com for the epoch definitions. Writes data/knowledge/ctf_ledger.json;
the builder reads only that file.

For each artifact the ledger records what the answer relies on, produced by the tool:
`od` dumps and `file` output (magic), the output of the extraction / decoding / `tr` /
XOR command the answer gives, `hashcat --identify` modes, and GNU `date` for timestamps.
`verified` is true only if every check for that artifact passed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import ctf_scenarios as cs  # noqa: E402

OUT = ROOT / "data/knowledge/ctf_ledger.json"
RAW = "https://raw.githubusercontent.com"
EPOCH_SOURCES = {
    "filetime": (f"{RAW}/wine-mirror/wine/master/dlls/ntdll/time.c",
                 [r"#define TICKSPERSEC\s+10000000",
                  r"#define SECS_1601_TO_1970\s+\(\(369 \* 365 \+ 89\) \* \(ULONGLONG\)SECSPERDAY\)"]),
    "webkit": (f"{RAW}/chromium/chromium/main/base/time/time.h",
               [r"microseconds since the Windows epoch \(1601\)"]),
    "cocoa": (f"{RAW}/apple/swift-corelibs-foundation/main/Sources/CoreFoundation/CFDate.c",
              [r"kCFAbsoluteTimeIntervalSince1970 = 978307200\.0L"]),
}
#: hash formats whose construction an answer states
FORMAT_SOURCES = {
    "mysql41": (f"{RAW}/mysql/mysql-server/8.0/sql/auth/password.cc",
                [r"#define PVERSION41_CHAR '\*'", r"compute_two_stage_sha1_hash"]),
}


def sh(cmd: str, cwd: Path) -> str:
    p = subprocess.run(["bash", "-c", cmd], cwd=cwd, capture_output=True, timeout=300,  # noqa: S603,S607
                       check=False)
    return p.stdout.decode("utf-8", "replace")


def identify(value: str, cwd: Path) -> list[list[Any]]:
    (cwd / "hash.txt").write_text(value + "\n")
    out = sh("hashcat --identify --quiet hash.txt 2>/dev/null || true", cwd)
    return [[int(m), n.strip()] for m, n in re.findall(r"^\s*(\d+) \| (.+?)\s+\|", out, re.M)]


def crypt_hash(spec: cs.Spec, cwd: Path) -> str:
    pw, salt = spec.params["secret"], spec.params["salt"]
    flag = {"md5crypt": "-1", "sha256crypt": "-5", "sha512crypt": "-6", "apr1": "-apr1"}
    if spec.sub in flag:
        return sh(f"openssl passwd {flag[spec.sub]} -salt {salt} {pw}", cwd).strip()
    # yescrypt via the system's libxcrypt (Ubuntu's default password hash)
    return sh(f"perl -e 'print crypt(q{{{pw}}}, q{{$y$j9T${salt}$}})'", cwd).strip()


def main() -> int:
    arts: dict[str, Any] = {}
    md4_ok = cs._md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"  # RFC 1320 test vector
    hashcat_modes = sh("hashcat --help", ROOT)
    no_yescrypt_mode = "yescrypt" not in hashcat_modes.lower()
    pam = Path("/etc/pam.d/common-password").read_text() if Path(
        "/etc/pam.d/common-password").exists() else ""
    ubuntu_yescrypt = bool(re.search(r"^password\s.*pam_unix\.so.*\byescrypt\b", pam, re.M))

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for spec in cs.specs():
            d = work / spec.id
            d.mkdir()
            e: dict[str, Any] = {"kind": spec.kind, "sub": spec.sub}
            ok = True
            if spec.kind == "encode":
                art = cs.encode_artifact(spec)
                (d / "c.txt").write_text(art + "\n")
                out = sh(cs.decode_pipeline(spec), d)
                ok = out == spec.params["flag"]
                e.update(sha256=cs.sha(art), decoded=out)
            elif spec.kind == "cipher":
                art = cs.cipher_artifact(spec)
                (d / "c.txt").write_text(art + "\n")
                if spec.sub in ("caesar", "atbash"):
                    out = sh(f"{cs.tr_command(spec)} < c.txt", d).strip()
                elif spec.sub == "xor":
                    k = spec.params["k"]
                    out = sh(f"python3 -c \"print(bytes(b ^ 0x{k:02x} for b in "
                             f"bytes.fromhex(open('c.txt').read().strip())).decode())\"", d).strip()
                else:
                    out = cs._vigenere(art, spec.params["key"], -1)
                ok = out == spec.params["plain"]
                e.update(sha256=cs.sha(art), decrypted=out)
            elif spec.kind == "time":
                art = cs.time_value(spec)
                out = sh(f"date -u -d @{cs.unix_seconds(spec)} +%Y-%m-%dT%H:%M:%SZ", d).strip()
                ok = out == spec.params["iso"]
                e.update(sha256=cs.sha(art), date_utc=out)
            elif spec.kind == "hash":
                pure = cs.hash_artifact(spec)
                value = pure if pure is not None else crypt_hash(spec, d)
                modes = identify(value, d)
                likely = cs.HASH_CONTEXT[spec.sub][1]
                if spec.sub == "mysql41":  # hashcat wants it without MySQL's leading '*'
                    e["identify_stripped"] = identify(value.lstrip("*"), d)
                    example = sh("hashcat --example-hashes -m 300 --quiet", d)
                    ok = not modes and 300 in [m for m, _ in e["identify_stripped"]] \
                        and bool(re.search(r"Example\.Hash\.+: [0-9a-f]{40}\s*$", example, re.M))
                elif spec.sub == "yescrypt":
                    ok = value.startswith("$y$") and not modes and no_yescrypt_mode \
                        and ubuntu_yescrypt
                else:
                    ok = bool(modes) and (likely is None or likely in [m for m, _ in modes])
                if spec.sub == "ntlm":
                    ok = ok and md4_ok
                e.update(sha256=cs.sha(value), hash=value, identify=modes)
            else:  # magic
                path = cs.magic_artifact(spec, d)
                data = path.read_bytes()
                name, magic, off, _label, keyword = cs.MAGIC[spec.sub]
                e.update(sha256=cs.sha(data), head_hex=data[:300].hex(),
                         od=sh(f"od -A x -t x1z -N 32 {name}", d).rstrip("\n"),
                         file=sh(f"file -b {name}", d).strip(),
                         file_z=sh(f"file -bz {name}", d).strip())
                if spec.sub == "tar":
                    e["od_257"] = sh(f"od -A x -t x1z -j 256 -N 16 {name}", d).rstrip("\n")
                ok = data[off:off + len(magic)] == magic and keyword in e["file"]
                if spec.sub in cs.SHOW_STEP:  # the command an answer shows must work
                    shown = subprocess.run(["bash", "-c", cs.SHOW_STEP[spec.sub][0].format(f=name)],  # noqa: S603,S607
                                           cwd=d, capture_output=True, timeout=300, check=False)
                    e["shown_step_rc"] = shown.returncode
                    ok = ok and shown.returncode == 0 and bool(shown.stdout.strip())
                if spec.sub in cs.NEXT_STEP:
                    cmd, must = cs.NEXT_STEP[spec.sub]
                    e["next_output"] = sh(cmd.format(f=name), d)
                    ok = ok and must in e["next_output"]
                    if must == "flag":
                        ok = ok and spec.params["flag"] in e["next_output"]
            e["verified"] = bool(ok)
            arts[spec.id] = e

    epochs = {}
    for name, (url, patterns) in EPOCH_SOURCES.items():
        with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
            text = r.read().decode("utf-8", "replace")
        epochs[name] = {"url": url, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                        "verified": all(re.search(p, text) for p in patterns)}
    formats = {}
    for name, (url, patterns) in FORMAT_SOURCES.items():
        with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
            text = r.read().decode("utf-8", "replace")
        formats[name] = {"url": url, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                         "verified": all(re.search(p, text) for p in patterns)}
    secs = int((cs.UNIX - cs.WIN).total_seconds())
    epochs["constants"] = {"secs_1601_to_1970": secs, "secs_1970_to_2001":
                           int((cs.COCOA - cs.UNIX).total_seconds()),
                           "verified": secs == (369 * 365 + 89) * 86400 == 11644473600}

    versions = {t: sh(c, ROOT).strip().splitlines()[0] for t, c in {
        "file": "file --version", "hashcat": "hashcat --version", "od": "od --version",
        "openssl": "openssl version", "date": "date --version"}.items()}
    ledger = {"schema": "gemma-cyber/ctf-ledger@1", "retrieved": dt.date.today().isoformat(),
              "tools": versions, "epochs": epochs, "formats": formats,
              "checks": {"md4_rfc1320_vector": md4_ok, "hashcat_has_no_yescrypt": no_yescrypt_mode,
                         "ubuntu_pam_uses_yescrypt": ubuntu_yescrypt},
              "artifacts": arts}
    OUT.write_text(json.dumps(ledger, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    bad = [k for k, v in arts.items() if not v["verified"]]
    bad += [k for k, v in epochs.items() if not v["verified"]]
    bad += [k for k, v in formats.items() if not v["verified"]]
    bad += [k for k, v in ledger["checks"].items() if not v]  # type: ignore[attr-defined]
    print(f"wrote {OUT}: {len(arts)} artifacts, {sum(v['verified'] for v in arts.values())} "
          f"verified; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
