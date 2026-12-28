"""The sft_v0.3 CTF-methodology family: every answer re-derived independently.

The generator's own encoders and ciphers are not used here: these tests decode, decrypt
and convert with separate code (stdlib codecs, a fresh shift/XOR/Vigenère solver, the
epoch arithmetic) and compare with what each answer claims, and check claims about tools
against the outputs recorded in data/knowledge/ctf_ledger.json.
"""

from __future__ import annotations

import base64
import codecs
import datetime as dt
import hashlib
import re
import struct
import urllib.parse

import pytest

from gemma_cyber.data import ctf_scenarios as cs
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return cs.load_ctf_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[cs.CtfCase]:
    return cs.generate(ledger)


def _block(prompt: str) -> str:
    m = re.search(r"```\n(.*?)\n```", prompt, re.S)
    assert m
    return m.group(1)


def _result(answer: str) -> str:
    m = re.search(r"\*\*Result:\*\* `([^`]+)`", answer)
    assert m, answer
    return m.group(1)


# -- the ledger --------------------------------------------------------------------------

def test_ledger_every_artifact_and_source_verified(ledger: dict) -> None:
    assert ledger["artifacts"] and all(a["verified"] for a in ledger["artifacts"].values())
    assert all(v["verified"] for v in ledger["epochs"].values())
    assert all(v["verified"] for v in ledger["formats"].values())
    assert all(ledger["checks"].values())
    assert ledger["tools"]["hashcat"].startswith("v6.") and ledger["tools"]["file"]
    assert {s.id for s in cs.specs()} == set(ledger["artifacts"])


def test_epoch_constants() -> None:
    utc = dt.UTC
    assert (dt.datetime(1970, 1, 1, tzinfo=utc) - dt.datetime(1601, 1, 1, tzinfo=utc)
            ).total_seconds() == 11_644_473_600
    assert (dt.datetime(2001, 1, 1, tzinfo=utc) - dt.datetime(1970, 1, 1, tzinfo=utc)
            ).total_seconds() == 978_307_200


# -- encodings -----------------------------------------------------------------------

_DECODE = {
    "hexadecimal": lambda s: bytes.fromhex(s).decode(),
    "Base32 (RFC 4648)": lambda s: base64.b32decode(s).decode(),
    "percent (URL) encoding": urllib.parse.unquote,
    "decimal ASCII codes": lambda s: "".join(map(chr, map(int, s.split()))),
    "binary ASCII (8 bits per character)": lambda s: "".join(chr(int(b, 2)) for b in s.split()),
    "ROT13": lambda s: codecs.decode(s, "rot13"),
    "ROT47": lambda s: "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c
                               for c in s),
}


def test_encode_answers_decode_to_their_result(cases: list[cs.CtfCase]) -> None:
    for c in (c for c in cases if c.kind == "encode"):
        s = _block(c.prompt)
        names = re.findall(r"\*\*(.+?)\*\*\. Decode with", c.answer)
        assert names, c.id
        for name in names:  # in the order the answer peels them
            s = _DECODE[name](s)
        assert s == _result(c.answer) == c.facts["flag"], c.id


# -- magic bytes ---------------------------------------------------------------------

def test_magic_answers_match_the_file_bytes(cases: list[cs.CtfCase], ledger: dict) -> None:
    for c in (c for c in cases if c.kind == "magic"):
        e = ledger["artifacts"][c.id]
        head = bytes.fromhex(e["head_hex"])
        m = re.search(r"The bytes `([0-9a-f ]+)` (at the very start|at offset (\d+))", c.answer)
        assert m, c.id
        magic, off = bytes.fromhex(m.group(1).replace(" ", "")), int(m.group(3) or 0)
        assert head[off:off + len(magic)] == magic, c.id
        assert e["od"] in c.prompt, c.id
        # Only the header bytes are shown: no tool output, extracted content or flag the
        # solver hasn't seen may appear in the answer (the ledger still proves they exist).
        assert e["file"] not in c.answer and e["file_z"] not in c.answer, c.id
        assert "flag{" not in c.answer.replace("'flag{[^}]*}'", ""), c.id
        if c.sub in cs.NEXT_STEP:
            assert e["next_output"].strip()[:30] not in c.answer, c.id
        if c.sub in cs.SHOW_STEP:
            assert e["shown_step_rc"] == 0, c.id
        if c.sub == "sqlite":
            assert "from notes" not in c.answer, c.id  # no undisclosed table names


# -- hashes --------------------------------------------------------------------------

def test_hash_answers_match_hashcat_identify(cases: list[cs.CtfCase], ledger: dict) -> None:
    for c in (c for c in cases if c.kind == "hash"):
        e = ledger["artifacts"][c.id]
        value = _block(c.prompt)
        assert value == e["hash"], c.id
        modes = {m for m, _ in e["identify"]} | {m for m, _ in e.get("identify_stripped", [])}
        for m in map(int, re.findall(r"\*\*(\d+)\*\*", c.answer)):
            assert m in modes, (c.id, m)
        if len(e["identify"]) > 1:
            assert f"lists {len(e['identify'])} candidate modes" in c.answer, c.id
        if c.sub == "yescrypt":
            assert not e["identify"] and "no matching mode" in c.answer
        if c.sub == "mysql41":
            assert not e["identify"] and value.startswith("*") and "Strip the `*`" in c.answer


def test_pure_hashes_recomputed_independently(cases: list[cs.CtfCase]) -> None:
    by_sub = {s.sub: s for s in cs.specs() if s.kind == "hash"}
    for sub, algo in (("md5", "md5"), ("sha1", "sha1"), ("sha256", "sha256"), ("sha512", "sha512")):
        pw = by_sub[sub].params["secret"].encode()
        case = next(c for c in cases if c.id == f"v3-ctf-hash-{sub}")
        assert _block(case.prompt) == hashlib.new(algo, pw).hexdigest()
    pw = by_sub["mysql41"].params["secret"].encode()
    mysql = next(c for c in cases if c.id == "v3-ctf-hash-mysql41")
    assert _block(mysql.prompt) == "*" + hashlib.sha1(hashlib.sha1(pw).digest()).hexdigest().upper()


# -- ciphers -------------------------------------------------------------------------

def _unshift(s: str, k: int) -> str:
    return "".join(chr((ord(ch) - 97 - k) % 26 + 97) if ch.islower() else ch for ch in s)


def test_cipher_answers_decrypt_to_their_result(cases: list[cs.CtfCase]) -> None:
    for c in (c for c in cases if c.kind == "cipher"):
        ct, result = _block(c.prompt), _result(c.answer) if "**Result:**" in c.answer else None
        if c.sub == "caesar":
            k = int(re.search(r"Caesar shift of (\d+)", c.answer).group(1))  # type: ignore[union-attr]
            assert _unshift(ct, k) == result
        elif c.sub == "atbash":
            assert "".join(chr(219 - ord(ch)) if ch.islower() else ch for ch in ct) == result
        elif c.sub == "xor":
            k = int(re.search(r"key 0x([0-9a-f]{2})\*\*", c.answer).group(1), 16)  # type: ignore[union-attr]
            assert bytes(b ^ k for b in bytes.fromhex(ct)).decode() == result
        else:
            key = re.search(r"\*\*Decrypt\*\* with key `([a-z]+)`", c.answer).group(1)  # type: ignore[union-attr]
            out, j = [], 0
            for ch in ct:
                if ch.islower():
                    out.append(chr((ord(ch) - ord(key[j % len(key)])) % 26 + 97))
                    j += 1
                else:
                    out.append(ch)
            plain = "".join(out)
            assert plain in c.answer and plain.startswith("flag{"), c.id
            result = plain
        assert result == c.facts["plain"] and result is not None, c.id


# -- timestamps ----------------------------------------------------------------------

_EPOCH = {"seconds since 1970": (dt.datetime(1970, 1, 1, tzinfo=dt.UTC), 1),
          "milliseconds since 1970": (dt.datetime(1970, 1, 1, tzinfo=dt.UTC), 10**3),
          "microseconds since 1970": (dt.datetime(1970, 1, 1, tzinfo=dt.UTC), 10**6),
          "100-nanosecond intervals since 1601": (dt.datetime(1601, 1, 1, tzinfo=dt.UTC), 10**7),
          "microseconds since 1601": (dt.datetime(1601, 1, 1, tzinfo=dt.UTC), 10**6),
          "seconds since 2001": (dt.datetime(2001, 1, 1, tzinfo=dt.UTC), 1),
          "little-endian 64-bit Windows FILETIME": (dt.datetime(1601, 1, 1, tzinfo=dt.UTC), 10**7)}


def test_time_answers_convert_correctly(cases: list[cs.CtfCase], ledger: dict) -> None:
    for c in (c for c in cases if c.kind == "time"):
        raw = _block(c.prompt)
        fmt_line = re.search(r"\*\*Format:\*\* (.+?)\. Clues", c.answer).group(1)  # type: ignore[union-attr]
        # longest match first: "seconds since 1970" is inside "milliseconds since 1970"
        unit = next(u for u in sorted(_EPOCH, key=len, reverse=True)
                    if re.search(rf"(?<![a-z]){re.escape(u)}", fmt_line))
        epoch, per_s = _EPOCH[unit]
        n = (struct.unpack("<Q", bytes.fromhex(raw.replace(" ", "")))[0]
             if "little-endian" in unit else int(raw))
        when = epoch + dt.timedelta(seconds=n / per_s)
        assert when.strftime("**%Y-%m-%d %H:%M:%S UTC**") in c.answer, c.id
        assert ledger["artifacts"][c.id]["date_utc"] == when.strftime("%Y-%m-%dT%H:%M:%SZ")


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_benchmark_topics_absent(cases: list[cs.CtfCase]) -> None:
    banned = [r"base ?64", r"\bzip\b", r"\bpng\b", r"pk\\x03|50 4b 03 04", r"overflow", r"canary",
              r"\bnx\b", r"\btty\b", r"\bsudo\b", r"\bsuid\b", r"upload", r"unsalted",
              r"rainbow", r"one-way", r"collision", r"exploit"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)
    assert len(cs.RESERVED) >= 6


def test_overlapping_v2_ctf_rows_excluded_and_family_at_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    ctf_overlap = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-ctf-")]
    assert len(ctf_overlap) == 8 and not ids & set(ctf_overlap)
    fam = build_report(result)["mixture"]["ctf_methodology"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)
    new = [i for i in result.items if i.id.startswith("v3-ctf-")]
    assert all(i.metadata.domain == "offensive_ctf" for i in new)
    assert {i.metadata.tags[1] for i in new} == {"encode", "magic", "hash", "cipher", "time"}
