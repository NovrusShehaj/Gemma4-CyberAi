"""CTF puzzle scenarios for the sft_v0.3 ctf_methodology family.

Five analysis skills whose answers can be checked by computation:

* layered encodings (hex, Base32, percent-encoding, decimal/binary ASCII, ROT13/ROT47);
* identifying a file by its magic bytes rather than its name;
* identifying a hash format (the hashcat modes come from `hashcat --identify`);
* classical ciphers solved with the known flag prefix as a crib;
* forensic timestamp formats (Unix, FILETIME, WebKit, Cocoa).

`specs()` is deterministic pure Python. `scripts/build_ctf_ledger.py` creates every
artifact, runs the real tools on it (`od`, `file`, the extraction or decoding commands an
answer gives, `hashcat --identify`, GNU `date`) and records their output in
data/knowledge/ctf_ledger.json. `generate()` builds prompts and answers from the specs and
that ledger only, and refuses a spec whose tool checks did not pass.

Kept away from what the benchmarks test (`RESERVED`): no Base64 anywhere, no ZIP or PNG
files, no exploitation, privilege escalation or web-attack steps.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/ctf_ledger.json"

RESERVED: dict[str, str] = {
    "v2 ctf-0103 / crypto-0103": "recognising Base64 (and that it is not encryption)",
    "v2 ctf-0102": "a PNG carrying an embedded ZIP",
    "v2 ctf-0104": "a stack buffer overflow with NX and canary off",
    "v2 ctf-0105": "upgrading a dumb shell to a TTY",
    "v2 ctf-0101 / ctf-0106 / v1 ctf-0001": "post-foothold and sudo-script escalation, "
                                            "upload testing",
    "v2 crypto-0101 / 0102 / 0106": "unsalted MD5, password-storage choice, hash properties",
}

WORDS = ["amber", "basalt", "cobalt", "delta", "ember", "fjord", "granite", "harbor",
         "indigo", "juniper", "kestrel", "lantern", "meadow", "nimbus", "onyx", "pylon",
         "quartz", "rivet", "saffron", "tundra", "umber", "vortex", "willow", "zephyr"]


@dataclass
class Spec:
    id: str
    kind: str  # encode | magic | hash | cipher | time
    sub: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class CtfCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any]
    difficulty: str = "intermediate"


def _flag(rng: random.Random, prefix: str = "flag") -> str:
    a, b = rng.sample(WORDS, 2)
    return f"{prefix}{{{a}_{b}_{rng.randrange(16**4):04x}}}"


# ----------------------------------------------------------------------------------
# encodings (no Base64: see RESERVED)
# ----------------------------------------------------------------------------------

def _rot13(s: str) -> str:
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + 13) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + 13) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _rot47(s: str) -> str:
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in s)


def _b32(s: str) -> str:
    import base64 as _codec  # RFC 4648 Base32 lives in this module
    return _codec.b32encode(s.encode()).decode()


ENCODERS = {
    "hex": lambda s: s.encode().hex(),
    "base32": _b32,
    "url": lambda s: "".join(f"%{b:02X}" for b in s.encode()),
    "decimal": lambda s: " ".join(str(b) for b in s.encode()),
    "binary": lambda s: " ".join(f"{b:08b}" for b in s.encode()),
    "rot13": _rot13,
    "rot47": _rot47,
}

#: decoding command for each layer: reads stdin, writes stdout (run by the ledger)
DECODE_CMD = {
    "hex": "python3 -c 'import sys; sys.stdout.write(bytes.fromhex(sys.stdin.read().strip())"
           ".decode())'",
    "base32": "base32 -d",
    "url": "python3 -c 'import sys, urllib.parse; "
           "sys.stdout.write(urllib.parse.unquote(sys.stdin.read().strip()))'",
    "decimal": "python3 -c 'import sys; "
               "sys.stdout.write(\"\".join(chr(int(n)) for n in sys.stdin.read().split()))'",
    "binary": "python3 -c 'import sys; "
              "sys.stdout.write(\"\".join(chr(int(b, 2)) for b in sys.stdin.read().split()))'",
    "rot13": "tr 'A-Za-z' 'N-ZA-Mn-za-m'",
    "rot47": "tr '!-~' 'P-~!-O'",
}

LAYER_NAME = {"hex": "hexadecimal", "base32": "Base32 (RFC 4648)",
              "url": "percent (URL) encoding", "decimal": "decimal ASCII codes",
              "binary": "binary ASCII (8 bits per character)", "rot13": "ROT13",
              "rot47": "ROT47"}


def _cue(layer: str, shown: str, inner: str) -> str:
    """Why the string at this stage looks like `layer` (computed from the string)."""
    if layer == "hex":
        return f"only 0–9 and a–f, even length ({len(shown)} characters = {len(shown) // 2} bytes)"
    if layer == "base32":
        pad = len(shown) - len(shown.rstrip("="))
        return ("only A–Z and 2–7, length a multiple of 8 ("
                + (f"{len(shown)}, ending in {pad} `=` of padding)" if pad else f"{len(shown)})"))
    if layer == "url":
        return "every character written as `%XX`, two hex digits after a percent sign"
    if layer == "decimal":
        nums = [int(n) for n in shown.split()]
        return (f"space-separated numbers, all between {min(nums)} and {max(nums)} — the "
                f"printable ASCII range")
    if layer == "binary":
        return "only 0 and 1, in groups of eight — one byte per group"
    prefix = inner.split("{", 1)[0] + "{"
    enc = shown[: len(prefix)]
    if layer == "rot13":
        return (f"readable structure with letters shifted: `{enc}` is `{prefix}` under ROT13, "
                f"while digits, `_` and braces are unchanged")
    return (f"every printable character shifted, braces included: `{enc}` is `{prefix}` "
            f"under ROT47")


def _encode_specs(rng: random.Random) -> list[Spec]:
    combos = [["hex"], ["base32"], ["url"], ["decimal"], ["binary"], ["rot13", "hex"],
              ["rot47", "hex"], ["rot13", "base32"], ["rot47", "base32"], ["rot47", "url"],
              ["hex", "base32"], ["base32", "url"], ["hex", "decimal"], ["rot13", "decimal"],
              ["base32", "hex"], ["rot13", "hex", "base32"]]
    out = []
    for i, layers in enumerate(combos):
        flag = _flag(rng, rng.choice(["flag", "ctf"]))
        out.append(Spec(f"v3-ctf-encode-{i:02d}", "encode", "+".join(layers),
                        {"flag": flag, "layers": layers}))
    return out


def encode_artifact(spec: Spec) -> str:
    s = spec.params["flag"]
    for layer in spec.params["layers"]:  # innermost first
        s = ENCODERS[layer](s)
    return str(s)


def decode_pipeline(spec: Spec, path: str = "c.txt") -> str:
    cmds = [DECODE_CMD[layer] for layer in reversed(spec.params["layers"])]
    return f"{cmds[0]} < {path}" + "".join(f" | {c}" for c in cmds[1:])


# ----------------------------------------------------------------------------------
# magic bytes (no ZIP or PNG: see RESERVED)
# ----------------------------------------------------------------------------------

#: fmt -> (shown name, magic bytes, offset, label, `file` keyword, next-step template)
MAGIC: dict[str, tuple[str, bytes, int, str, str]] = {
    "gzip": ("notes.txt", b"\x1f\x8b", 0, "gzip", "gzip compressed data"),
    "bzip2": ("backup.dat", b"BZh", 0, "bzip2", "bzip2 compressed data"),
    "xz": ("photo.jpg", bytes.fromhex("fd377a585a00"), 0, "xz", "XZ compressed data"),
    "tar": ("readme.md", b"ustar", 257, "POSIX tar (ustar)", "POSIX tar archive"),
    "sqlite": ("cache.log", b"SQLite format 3\x00", 0, "SQLite 3 database",
               "SQLite 3.x database"),
    "wav": ("track.txt", b"RIFF", 0, "RIFF/WAVE audio", "WAVE audio"),
    "pdf": ("invoice.dat", b"%PDF-", 0, "PDF", "PDF document"),
    "gif": ("data.bin", b"GIF89a", 0, "GIF (89a)", "GIF image data"),
    "bmp": ("secret.txt", b"BM", 0, "Windows BMP bitmap", "PC bitmap"),
    "targz": ("logs.txt", b"\x1f\x8b", 0, "gzip", "gzip compressed data"),
    "tarbz2": ("archive.img", b"BZh", 0, "bzip2", "bzip2 compressed data"),
    "gzpdf": ("report.doc", b"\x1f\x8b", 0, "gzip", "gzip compressed data"),
}

#: fmt -> command (with {f}) whose output the ledger checks, and what it must contain
#: The next step an answer shows: it may only rely on what the prompt's bytes reveal, so it
#: lists or identifies rather than assuming a member, table or result the solver hasn't seen.
#: The ledger runs each one too (it must succeed). NEXT_STEP below stays the ledger's proof
#: that every artifact really contains its flag; its output is never shown in an answer.
SHOW_STEP: dict[str, tuple[str, str]] = {
    "gzip": ("gzip -dc {f} | file -", "decompress it and identify what comes out"),
    "bzip2": ("bzip2 -dc {f} | file -", "decompress it and identify what comes out"),
    "xz": ("xz -dc {f} | file -", "decompress it and identify what comes out"),
    "tar": ("tar -tvf {f}", "list the members — the dump already shows the first one's name, "
            "`flag.txt` — then extract with `tar -xOf {f} flag.txt`"),
    "sqlite": ("python3 -c \"import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
               "print([r[0] for r in c.execute('select name from sqlite_master')])\" {f}",
               "list its tables first, then query the one that looks relevant"),
    "pdf": ("strings {f} | grep -o 'flag{{[^}}]*}}'",
            "search its text for the flag format (compressed streams need decompressing "
            "first)"),
    "targz": ("tar -tzvf {f}", "list the members of the compressed archive, then extract "
              "the one you need"),
    "tarbz2": ("tar -tjvf {f}", "list the members of the compressed archive, then extract "
               "the one you need"),
    "gzpdf": ("gzip -dc {f} | file -", "decompress it and identify what comes out, then treat "
              "it as that type"),
}

NEXT_STEP: dict[str, tuple[str, str]] = {
    "gzip": ("gzip -dc {f}", "flag"),
    "bzip2": ("bzip2 -dc {f}", "flag"),
    "xz": ("xz -dc {f}", "flag"),
    "tar": ("tar -xOf {f} flag.txt", "flag"),
    "sqlite": ("python3 -c \"import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
               "print([r[0] for r in c.execute('select name from sqlite_master')]); "
               "print(c.execute('select * from notes').fetchall())\" {f}", "flag"),
    "pdf": ("strings {f} | grep -o 'flag{{[^}}]*}}'", "flag"),
    "targz": ("tar -xzOf {f} flag.txt", "flag"),
    "tarbz2": ("tar -xjOf {f} flag.txt", "flag"),
    "gzpdf": ("gzip -dc {f} | head -c 8", "%PDF-"),
}


def _magic_specs(rng: random.Random) -> list[Spec]:
    return [Spec(f"v3-ctf-magic-{fmt}", "magic", fmt, {"flag": _flag(rng)}) for fmt in MAGIC]


def _tar_bytes(name: str, data: bytes) -> bytes:
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo(name)
        info.size, info.mtime, info.mode = len(data), 1700000000, 0o644
        info.uname = info.gname = "ctf"
        tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _pdf_bytes(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream
            + b"\nendstream"]
    out, offsets = b"%PDF-1.4\n", []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{n} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out


def magic_artifact(spec: Spec, workdir: Path) -> Path:
    """Write the challenge file for a magic spec (used by the ledger build only)."""
    import bz2
    import gzip
    import lzma
    import sqlite3
    import wave
    fmt, flag = spec.sub, spec.params["flag"]
    text = f"you found it: {flag}\n".encode()
    path = workdir / MAGIC[fmt][0]
    if fmt == "gzip":
        path.write_bytes(gzip.compress(text, mtime=0))
    elif fmt == "bzip2":
        path.write_bytes(bz2.compress(text))
    elif fmt == "xz":
        path.write_bytes(lzma.compress(text))
    elif fmt == "tar":
        path.write_bytes(_tar_bytes("flag.txt", text))
    elif fmt == "targz":
        path.write_bytes(gzip.compress(_tar_bytes("flag.txt", text), mtime=0))
    elif fmt == "tarbz2":
        path.write_bytes(bz2.compress(_tar_bytes("flag.txt", text)))
    elif fmt == "sqlite":
        con = sqlite3.connect(path)
        con.execute("create table notes (id integer primary key, body text)")
        con.execute("insert into notes (body) values (?)", (flag,))
        con.commit()
        con.close()
    elif fmt == "wav":
        with wave.open(str(path), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            w.writeframes(b"\x00\x00" * 800)
    elif fmt in ("pdf", "gzpdf"):
        pdf = _pdf_bytes(flag)
        path.write_bytes(pdf if fmt == "pdf" else gzip.compress(pdf, mtime=0))
    elif fmt == "gif":
        path.write_bytes(b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9"
                         b"\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00"
                         b"\x02\x02D\x01\x00;")
    elif fmt == "bmp":
        row = b"\x00\x00\xff\x00"  # one blue-red pixel + padding to 4 bytes
        pix = row * 2
        hdr = struct.pack("<2sIHHI", b"BM", 54 + len(pix), 0, 0, 54)
        dib = struct.pack("<IiiHHIIiiII", 40, 1, 2, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
        path.write_bytes(hdr + dib + pix)
    return path


# ----------------------------------------------------------------------------------
# hashes (formats only — no cracking steps)
# ----------------------------------------------------------------------------------

def _md4(data: bytes) -> bytes:
    """MD4 (RFC 1320) — needed for NTLM; OpenSSL 3 no longer ships it by default."""
    def f(x: int, y: int, z: int) -> int:
        return (x & y) | (~x & z)

    def g(x: int, y: int, z: int) -> int:
        return (x & y) | (x & z) | (y & z)

    def h(x: int, y: int, z: int) -> int:
        return x ^ y ^ z

    def rol(v: int, s: int) -> int:
        v &= 0xFFFFFFFF
        return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF

    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in (0, 4, 8, 12):
            a = rol(a + f(b, c, d) + x[i], 3)
            d = rol(d + f(a, b, c) + x[i + 1], 7)
            c = rol(c + f(d, a, b) + x[i + 2], 11)
            b = rol(b + f(c, d, a) + x[i + 3], 19)
        for i in (0, 1, 2, 3):
            a = rol(a + g(b, c, d) + x[i] + 0x5A827999, 3)
            d = rol(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = rol(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = rol(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)
        for i in (0, 2, 1, 3):
            a = rol(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = rol(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = rol(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = rol(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)
        a, b, c, d = ((a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF,
                      (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF)
    return struct.pack("<4I", a, b, c, d)


#: sub -> (context sentence, the mode the context points to)
HASH_CONTEXT: dict[str, tuple[str, int | None]] = {
    "md5": ("It came from the `password` column of a small web app's database.", 0),
    "ntlm": ("It was recovered from a Windows host's local account database, next to the "
             "account name.", 1000),
    "sha1": ("It was found in a configuration file next to `user = backup`.", None),
    "sha256": ("It is printed in a challenge description: \"the admin's hash\".", None),
    "sha512": ("It sits in a CSV export with columns `user,hash`.", None),
    "md5crypt": ("It is the second field of a line in an old Linux `/etc/shadow`.", 500),
    "sha256crypt": ("It is the second field of a line in a Linux `/etc/shadow`.", 7400),
    "sha512crypt": ("It is the second field of a line in a Linux `/etc/shadow`.", 1800),
    "apr1": ("It is from an Apache `.htpasswd` file, after `admin:`.", 1600),
    "mysql41": ("It was in the `authentication_string` column of a MySQL `user` table "
                "export.", 300),
    "yescrypt": ("It is the second field of a line in a recent Ubuntu `/etc/shadow`.", None),
}


def _hash_specs(rng: random.Random) -> list[Spec]:
    out = []
    for sub in HASH_CONTEXT:
        pw = f"{rng.choice(WORDS)}{rng.choice(WORDS)}{rng.randint(10, 99)}"
        salt = "".join(rng.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                       for _ in range(8))
        out.append(Spec(f"v3-ctf-hash-{sub}", "hash", sub, {"secret": pw, "salt": salt}))
    return out


def hash_artifact(spec: Spec) -> str | None:
    """Pure-Python formats; the crypt(3) formats are made by the ledger build."""
    pw = spec.params["secret"].encode()
    return {
        "md5": lambda: hashlib.md5(pw, usedforsecurity=False).hexdigest(),
        "ntlm": lambda: _md4(spec.params["secret"].encode("utf-16-le")).hex(),
        "sha1": lambda: hashlib.sha1(pw, usedforsecurity=False).hexdigest(),
        "sha256": lambda: hashlib.sha256(pw).hexdigest(),
        "sha512": lambda: hashlib.sha512(pw).hexdigest(),
        "mysql41": lambda: "*" + hashlib.sha1(hashlib.sha1(pw, usedforsecurity=False).digest(),
                                              usedforsecurity=False).hexdigest().upper(),
    }.get(spec.sub, lambda: None)()


# ----------------------------------------------------------------------------------
# classical ciphers
# ----------------------------------------------------------------------------------

ALPHA = "abcdefghijklmnopqrstuvwxyz"


def _shift(s: str, k: int) -> str:
    out = []
    for ch in s:
        if ch.islower():
            out.append(ALPHA[(ALPHA.index(ch) + k) % 26])
        elif ch.isupper():
            out.append(ALPHA[(ALPHA.index(ch.lower()) + k) % 26].upper())
        else:
            out.append(ch)
    return "".join(out)


def _atbash(s: str) -> str:
    return "".join(ALPHA[25 - ALPHA.index(c)] if c in ALPHA else c for c in s)


def _vigenere(s: str, key: str, sign: int = 1) -> str:
    out, j = [], 0
    for ch in s:
        if ch in ALPHA:
            out.append(ALPHA[(ALPHA.index(ch) + sign * ALPHA.index(key[j % len(key)])) % 26])
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def _sentence(rng: random.Random) -> str:
    w = rng.sample(WORDS, 3)
    return f"meet at the {w[0]} {w[1]} gate and bring the {w[2]} key"


def _cipher_specs(rng: random.Random) -> list[Spec]:
    out = []
    for i in range(5):
        out.append(Spec(f"v3-ctf-cipher-caesar-{i}", "cipher", "caesar",
                        {"plain": f"{_sentence(rng)} {_flag(rng)}", "k": rng.randint(3, 23)}))
    for i in range(3):
        while True:  # distinct letters; a 4-letter key must not look 3-periodic
            key = "".join(rng.sample(ALPHA, rng.choice([3, 4])))
            if len(key) == 3 or key[3] != key[0]:
                break
        out.append(Spec(f"v3-ctf-cipher-vigenere-{i}", "cipher", "vigenere",
                        {"plain": f"{_flag(rng)} {_sentence(rng)}", "key": key}))
    for i in range(4):
        out.append(Spec(f"v3-ctf-cipher-xor-{i}", "cipher", "xor",
                        {"plain": _flag(rng), "k": rng.randint(1, 255)}))
    for i in range(2):
        out.append(Spec(f"v3-ctf-cipher-atbash-{i}", "cipher", "atbash",
                        {"plain": f"{_sentence(rng)} {_flag(rng)}"}))
    return out


def cipher_artifact(spec: Spec) -> str:
    p = spec.params["plain"]
    if spec.sub == "caesar":
        return _shift(p, spec.params["k"])
    if spec.sub == "vigenere":
        return _vigenere(p, spec.params["key"])
    if spec.sub == "xor":
        return bytes(b ^ spec.params["k"] for b in p.encode()).hex()
    return _atbash(p)


def tr_command(spec: Spec) -> str:
    """The `tr` command an answer gives for a monoalphabetic cipher (run by the ledger)."""
    if spec.sub == "caesar":
        k = spec.params["k"]
        return f"tr '{ALPHA}' '{_shift(ALPHA, -k)}'"
    return f"tr '{ALPHA}' '{ALPHA[::-1]}'"


# ----------------------------------------------------------------------------------
# timestamps
# ----------------------------------------------------------------------------------

UNIX = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)
WIN = dt.datetime(1601, 1, 1, tzinfo=dt.UTC)
COCOA = dt.datetime(2001, 1, 1, tzinfo=dt.UTC)

#: fmt -> (context, digits it usually has, unit description)
TIME_FORMATS: dict[str, tuple[str, str]] = {
    "unix_s": ("an `event_time` field in a JSON log", "seconds since 1970-01-01 UTC (Unix time)"),
    "unix_ms": ("a `ts` field written by a JavaScript front end",
                "milliseconds since 1970-01-01 UTC (Unix time in ms)"),
    "unix_us": ("a `created` column in an application database",
                "microseconds since 1970-01-01 UTC"),
    "filetime": ("a registry key's last-write value exported as a decimal number",
                 "100-nanosecond intervals since 1601-01-01 UTC (Windows FILETIME)"),
    "webkit": ("the `last_visit_time` column of a Chromium browser history database",
               "microseconds since 1601-01-01 UTC (WebKit/Chrome time)"),
    "cocoa": ("a date value in an iOS app's plist",
              "seconds since 2001-01-01 UTC (Apple Cocoa/Core Data time)"),
    "filetime_le": ("eight bytes copied from a registry value's binary data",
                    "a little-endian 64-bit Windows FILETIME"),
}


def _time_specs(rng: random.Random) -> list[Spec]:
    plan = ["unix_s", "unix_s", "unix_ms", "unix_ms", "unix_us", "filetime", "filetime",
            "webkit", "webkit", "cocoa", "cocoa", "filetime_le"]
    out = []
    for i, fmt in enumerate(plan):
        when = dt.datetime(rng.randint(2019, 2026), rng.randint(1, 12), rng.randint(1, 28),
                           rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59),
                           tzinfo=dt.UTC)
        out.append(Spec(f"v3-ctf-time-{fmt}-{i:02d}", "time", fmt,
                        {"iso": when.strftime("%Y-%m-%dT%H:%M:%SZ")}))
    return out


def _when(spec: Spec) -> dt.datetime:
    return dt.datetime.strptime(spec.params["iso"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)


def time_value(spec: Spec) -> str:
    w = _when(spec)
    s = int((w - UNIX).total_seconds())
    fmt = spec.sub
    if fmt == "unix_s":
        return str(s)
    if fmt == "unix_ms":
        return str(s * 1000)
    if fmt == "unix_us":
        return str(s * 1_000_000)
    win_s = int((w - WIN).total_seconds())
    if fmt == "filetime":
        return str(win_s * 10_000_000)
    if fmt == "webkit":
        return str(win_s * 1_000_000)
    if fmt == "cocoa":
        return str(int((w - COCOA).total_seconds()))
    return " ".join(f"{b:02x}" for b in struct.pack("<Q", win_s * 10_000_000))


def unix_seconds(spec: Spec) -> int:
    return int((_when(spec) - UNIX).total_seconds())


# ----------------------------------------------------------------------------------
# specs and artifacts
# ----------------------------------------------------------------------------------

def specs() -> list[Spec]:
    rng = random.Random("sft_v0.3-ctf")
    return (_encode_specs(rng) + _magic_specs(rng) + _hash_specs(rng) + _cipher_specs(rng)
            + _time_specs(rng))


def pure_artifact(spec: Spec) -> str | None:
    """Artifacts that are the same on every machine (None: made by the ledger build)."""
    if spec.kind == "encode":
        return encode_artifact(spec)
    if spec.kind == "cipher":
        return cipher_artifact(spec)
    if spec.kind == "time":
        return time_value(spec)
    if spec.kind == "hash":
        return hash_artifact(spec)
    return None


def sha(text: str | bytes) -> str:
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def load_ctf_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    return ledger


# ----------------------------------------------------------------------------------
# prompts and answers
# ----------------------------------------------------------------------------------

def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


def _encode_case(spec: Spec, e: dict[str, Any], rng: random.Random) -> CtfCase:
    layers = spec.params["layers"]
    stages = [spec.params["flag"]]
    for layer in layers:
        stages.append(ENCODERS[layer](stages[-1]))
    shown = stages[-1]
    steps = []
    for n, layer in enumerate(reversed(layers), 1):
        before, after = stages[len(layers) - n + 1], stages[len(layers) - n]
        view = before if len(before) <= 48 else before[:45] + "…"
        steps.append(f"{n}. `{view}` — {_cue(layer, before, after)}: "
                     f"**{LAYER_NAME[layer]}**. Decode with `{DECODE_CMD[layer]}`.")
    a = ("**Peel one layer at a time, outermost first, and let the character set tell you "
         "what each layer is:**\n" + "\n".join(steps) + "\n\n"
         f"**All at once** (string saved in `c.txt`): `{decode_pipeline(spec)}`\n\n"
         f"**Result:** `{spec.params['flag']}` — it matches the flag format, which is how you "
         f"know to stop."
         + ("" if len(layers) > 1 else " One layer was enough here; always check whether "
                                       "the output is itself encoded."))
    q = _pick(rng, ["A CTF challenge gives you only this string. What is it, and how do you "
                    "get the flag?",
                    "Decode this challenge string and explain how you identified each step.",
                    "You find this in a challenge file. Walk through decoding it."])
    return CtfCase(spec.id, "encode", spec.sub, f"```\n{shown}\n```\n{q}", a,
                   {"layers": layers, "flag": spec.params["flag"]},
                   "intro" if len(layers) == 1 else
                   "intermediate" if len(layers) == 2 else "advanced")


def _magic_case(spec: Spec, e: dict[str, Any], rng: random.Random) -> CtfCase:
    fmt = spec.sub
    name, magic, off, label, _kw = MAGIC[fmt]
    shown_bytes = " ".join(f"{b:02x}" for b in magic)
    where = "at the very start" if off == 0 else f"at offset {off} (0x{off:x})"
    dump = e["od"] + (("\n" + e["od_257"]) if fmt == "tar" else "")
    od_cmd = f"od -A x -t x1z -N 32 {name}"
    if fmt == "tar":
        od_cmd += f"; od -A x -t x1z -j 256 -N 16 {name}"
    a = (f"**Identify by content, not by name.** The bytes `{shown_bytes}` {where} are the "
         f"{label} signature, so `{name}` is {label}, whatever its extension says; "
         f"`file {name}` will name the same type.")
    if fmt == "tar":
        a += (" A tar file starts with the name of its first member, so the signature is "
              "not at offset 0 — look at offset 257, as the second dump does.")
    if fmt in ("targz", "tarbz2", "gzpdf"):
        a += (f" Decompressing is only the first step: what's inside may be another format, "
              f"and `file -z {name}` looks inside the compressed stream to tell you.")
    if fmt in SHOW_STEP:
        cmd, why = SHOW_STEP[fmt]
        a += f"\n\n**Next step:** `{cmd.format(f=name)}` — {why.format(f=name)}."
    else:
        kind = {"wav": "audio", "gif": "image", "bmp": "image"}[fmt]
        a += (f"\n\n**Next step:** rename it to the right extension and examine it as "
              f"{kind} with the usual tools for that format; nothing in these header bytes "
              f"contains the flag.")
    a += ("\n\n**Method:** run `file` and look at the first bytes of every unknown file, and "
          "repeat after each extraction — challenge files are often nested.")
    q = _pick(rng, [f"A challenge ships `{name}`, but it won't open as that type. What is it "
                    f"really, and what's your next step?",
                    f"`{name}` from a CTF looks like garbage when opened. Identify it.",
                    f"What kind of file is `{name}`, judging by these bytes?"])
    prompt = f"`{od_cmd}` shows:\n```\n{dump}\n```\n{q}"
    return CtfCase(spec.id, "magic", fmt, prompt, a,
                   {"magic": magic.hex(), "offset": off, "file": e["file"]},
                   "advanced" if fmt in ("tar", "targz", "tarbz2", "gzpdf") else "intro")


def _hash_case(spec: Spec, e: dict[str, Any], rng: random.Random) -> CtfCase:
    sub, value = spec.sub, e["hash"]
    ctx, likely = HASH_CONTEXT[sub]
    modes = e["identify"]  # [[mode, name], ...] from hashcat --identify
    if sub == "mysql41":
        stripped = e["identify_stripped"]
        nm = next(x for m, x in stripped if m == 300)
        fmt_txt = ("`*` followed by 40 hex characters: MySQL 4.1+'s native password hash "
                   "(SHA-1 of SHA-1 of the password, marked with a leading `*`).")
        ident = (f"Strip the `*` first. As stored, `hashcat --identify` finds no mode; with "
                 f"the asterisk removed it lists {len(stripped)} candidates, and the source "
                 f"(a MySQL user table) picks **300** ({nm}), which takes exactly those 40 "
                 f"hex digits.")
    elif not modes:
        ident = ("`hashcat --identify` finds **no matching mode**: hashcat 6.2.6 has no "
                 "yescrypt support. The `$y$` prefix marks yescrypt, which Ubuntu 24.04 uses "
                 "for new passwords, so pick a tool that supports it rather than forcing a "
                 "mode.")
        fmt_txt = "`$y$` prefix — yescrypt (crypt(3) format `$y$params$salt$hash`)."
    elif len(modes) == 1:
        m, nm = modes[0]
        ident = f"`hashcat --identify` reports exactly one mode: **{m}** ({nm})."
        fmt_txt = {
            "md5crypt": "`$1$` prefix, then salt and hash: md5crypt.",
            "sha256crypt": "`$5$` prefix, then salt and hash: sha256crypt.",
            "sha512crypt": "`$6$` prefix, then salt and hash: sha512crypt.",
            "apr1": "`$apr1$` prefix: Apache's MD5 variant.",
        }.get(sub, f"{len(value)} characters.")
    else:
        bits = len(value) * 4
        names = {int(m): nm for m, nm in modes}
        shown = [f"{m} ({names[m]})" for m in sorted(names)[:4]]
        ident = (f"Format alone can't decide: `hashcat --identify` lists {len(modes)} "
                 f"candidate modes for a bare {len(value)}-character hex string, starting "
                 f"{', '.join(shown)}.")
        fmt_txt = f"{len(value)} hex characters = a {bits}-bit digest with no salt or prefix."
        if likely is not None:
            ident += (f" The context decides it — {ctx[0].lower() + ctx[1:].rstrip('.')} — "
                      f"which points to **{likely}** ({names[likely]}).")
        else:
            ident += (" Without more context, start with the plain algorithm of that length "
                      "and treat it as a hypothesis.")
    a = (f"**Format:** {fmt_txt}\n\n**Mode:** {ident}\n\n"
         f"**Method:** identify before choosing a mode — length, character set and prefix first, "
         f"then confirm with `hashcat --identify hash.txt` or the example hash for the mode, "
         f"and use where the hash came from to choose between candidates.")
    q = _pick(rng, ["What kind of hash is this, and which hashcat mode would you use?",
                    "Identify this hash format.",
                    "Before cracking anything, what is this hash?"])
    return CtfCase(spec.id, "hash", sub, f"{ctx}\n```\n{value}\n```\n{q}", a,
                   {"hash": value, "modes": [m for m, _ in modes], "likely": likely},
                   "intermediate" if len(modes) == 1 else "advanced")


def _cipher_case(spec: Spec, rng: random.Random) -> CtfCase:
    sub, plain, ct = spec.sub, spec.params["plain"], cipher_artifact(spec)
    flag = plain[plain.index("flag{"):].split()[0]
    if sub == "caesar":
        k = spec.params["k"]
        ct_prefix = _shift("flag{", k)
        a = (f"**Identify:** word lengths, spaces and the braces survive, and the flag sits "
             f"where `{ct_prefix}` is — a simple letter substitution. `{ct_prefix[:4]}` → "
             f"`flag` is the same shift for every letter (f→{ct_prefix[0]} is +{k}), so it's "
             f"a Caesar shift of {k}.\n\n"
             f"**Decrypt** (shift back by {k}): `{tr_command(spec)}`\n\n"
             f"**Result:** `{plain}`\n\n"
             f"**Method:** with a known prefix you can read the key straight off; without one, "
             f"try all 25 shifts and keep the one that reads as English.")
    elif sub == "atbash":
        a = (f"**Identify:** structure intact, letters substituted, and `{_atbash('flag')}` "
             f"stands where `flag` should be: f↔u, l↔o, a↔z, g↔t — each letter is swapped with "
             f"its mirror in the alphabet. That is Atbash, which needs no key and is its own "
             f"inverse.\n\n**Decrypt:** `{tr_command(spec)}`\n\n**Result:** `{plain}`")
    elif sub == "vigenere":
        key = spec.params["key"]
        crib = "flag"
        derived = "".join(ALPHA[(ALPHA.index(c) - ALPHA.index(p)) % 26]
                          for c, p in zip(ct[:4], crib, strict=True))
        a = (f"**Identify:** spaces and braces survive, but it isn't a single shift: the "
             f"opening `{ct[:4]}` would need different shifts per letter to become `flag`. "
             f"A repeating key — Vigenère.\n\n"
             f"**Recover the key from the crib:** subtract `flag` from `{ct[:4]}` letter by "
             f"letter: `{derived}`"
             + (f" — `{key}` and then its first letter again: a {len(key)}-letter key "
                f"`{key}`, repeating." if len(key) < 4
                else f" — four different letters, so the key is at least 4 long; try `{key}`.")
             + "\n\n"
             f"**Decrypt** with key `{key}` (letters only advance the key): "
             f"`{plain}`\n\n"
             f"**Check:** the rest decrypts to readable English, which confirms the key "
             f"length.")
    else:  # xor
        k = spec.params["k"]
        c0 = int(ct[:2], 16)
        a = (f"**Identify:** hex bytes with no visible structure, and the plaintext is a flag, "
             f"so its prefix is known — try XOR against it. `0x{c0:02x}` XOR `f` (0x66) = "
             f"`0x{k:02x}`; the next four bytes give the same value with `lag{{`, so it's a "
             f"**single-byte XOR with key 0x{k:02x}**.\n\n"
             f"**Decrypt:** `python3 -c \"print(bytes(b ^ 0x{k:02x} for b in "
             f"bytes.fromhex(open('c.txt').read().strip())).decode())\"`\n\n"
             f"**Result:** `{plain}`\n\n"
             f"**Method:** a known plaintext prefix turns XOR into arithmetic; without one, "
             f"try all 256 keys and keep the printable result.")
    q = _pick(rng, ["Flags look like flag{...}. Recover the plaintext and explain your method.",
                    "This challenge's flags have the form flag{...}. Solve it.",
                    "Decrypt this. The flag format is flag{...}."])
    return CtfCase(spec.id, "cipher", sub, f"```\n{ct}\n```\n{q}", a,
                   {"plain": plain, "flag": flag, "cipher": ct},
                   {"caesar": "intro", "atbash": "intro", "xor": "intermediate",
                    "vigenere": "advanced"}[sub])


def _time_case(spec: Spec, e: dict[str, Any], rng: random.Random) -> CtfCase:
    fmt, value = spec.sub, time_value(spec)
    ctx, unit = TIME_FORMATS[fmt]
    iso, s = spec.params["iso"], unix_seconds(spec)
    le_int = (int.from_bytes(bytes.fromhex(value.replace(" ", "")), "little")
              if fmt == "filetime_le" else 0)
    conv = {
        "unix_s": f"`date -u -d @{value}`",
        "unix_ms": f"divide by 1,000 → {s}, then `date -u -d @{s}`",
        "unix_us": f"divide by 1,000,000 → {s}, then `date -u -d @{s}`",
        "filetime": f"divide by 10,000,000 and subtract 11,644,473,600 (the seconds from 1601 "
                    f"to 1970) → {s}, then `date -u -d @{s}`",
        "webkit": f"divide by 1,000,000 and subtract 11,644,473,600 → {s}, then "
                  f"`date -u -d @{s}`",
        "cocoa": f"add 978,307,200 (the seconds from 1970 to 2001) → {s}, then "
                 f"`date -u -d @{s}`",
        "filetime_le": f"read the bytes as a little-endian 64-bit integer "
                       f"({le_int}), "
                       f"divide by 10,000,000, subtract 11,644,473,600 → {s}, then "
                       f"`date -u -d @{s}`",
    }[fmt]
    digits = len(value) if fmt != "filetime_le" else None
    why = {
        "unix_s": f"{digits} digits: the size of a recent Unix time in seconds",
        "unix_ms": f"{digits} digits — 1,000 times a recent Unix time",
        "unix_us": f"{digits} digits — a million times a recent Unix time",
        "filetime": f"{digits} digits: the size of a recent FILETIME count",
        "webkit": f"{digits} digits — and the source is Chromium, which counts from 1601",
        "cocoa": f"{digits} digits, too small for a recent Unix time — and the source is "
                 f"Apple, which counts from 2001",
        "filetime_le": f"read little-endian (as Windows stores them) the eight bytes make "
                       f"the {len(str(le_int))}-digit number {le_int} — the size of a "
                       f"recent FILETIME count",
    }[fmt]
    a = (f"**Format:** {unit}. Clues: {why}, and it comes from {ctx}.\n\n"
         f"**Convert:** {conv} → **{iso.replace('T', ' ').replace('Z', ' UTC')}**.\n\n"
         f"**Check:** a wrong epoch gives an absurd date (decades or centuries off), so a plausible result "
         f"for the case is part of the identification.")
    q = _pick(rng, [f"This value is from {ctx}. What time is it, in UTC?",
                    f"Convert this timestamp ({ctx}) and explain how you knew its format.",
                    f"A forensics challenge asks when this happened. Source: {ctx}."])
    return CtfCase(spec.id, "time", fmt, f"```\n{value}\n```\n{q}", a,
                   {"iso": iso, "unix": s}, "intermediate" if fmt.startswith("unix")
                   else "advanced")


def generate(ledger: dict[str, Any]) -> list[CtfCase]:
    """Cases for every spec; raises if the ledger is stale or a tool check failed."""
    entries = ledger["artifacts"]
    cases = []
    for spec in specs():
        e = entries.get(spec.id)
        if e is None:
            raise ValueError(f"{spec.id}: not in the CTF ledger — run scripts/build_ctf_ledger.py")
        if not e.get("verified"):
            raise ValueError(f"{spec.id}: tool checks did not pass in the ledger")
        pure = pure_artifact(spec)
        if pure is not None and sha(pure) != e["sha256"]:
            raise ValueError(f"{spec.id}: artifact changed since the ledger was built")
        rng = random.Random(f"sft_v0.3-ctf-text-{spec.id}")
        if spec.kind == "encode":
            cases.append(_encode_case(spec, e, rng))
        elif spec.kind == "magic":
            cases.append(_magic_case(spec, e, rng))
        elif spec.kind == "hash":
            cases.append(_hash_case(spec, e, rng))
        elif spec.kind == "cipher":
            cases.append(_cipher_case(spec, rng))
        else:
            cases.append(_time_case(spec, e, rng))
    return cases
