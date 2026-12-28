"""The sft_v0.3 detection-engineering family: engine verdicts predicted independently.

For Suricata the test parses the scenario's packets itself and predicts each rule's alert
count from the keyword semantics (URI decoding, host lowercasing, per-packet dsize,
threshold arithmetic, direction, pass-before-alert). Regexes are re-run in Python and the
other flavours checked against their documented semantics. Every jq filter is
re-implemented in Python with jq's rules (truthiness, `//`, `contains`, string order).
Each prediction must agree with both the answer and the recorded engine output.
"""

from __future__ import annotations

import ipaddress
import re
import struct
from urllib.parse import unquote

import pytest

from gemma_cyber.data import detection_scenarios as ds
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ds.load_detection_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ds.DetCase]:
    return ds.generate(ledger)


def _case(cases: list[ds.DetCase], cid: str) -> ds.DetCase:
    return next(c for c in cases if c.id == cid)


# -- Suricata --------------------------------------------------------------------------

def _payloads(pkts: list[bytes]) -> list[dict]:
    out = []
    for b in pkts:
        ihl = (b[0] & 0xF) * 4
        src, dst = str(ipaddress.ip_address(b[12:16])), str(ipaddress.ip_address(b[16:20]))
        if b[9] == 6:
            sp, dp = struct.unpack("!HH", b[ihl:ihl + 4])
            data = b[ihl + (b[ihl + 12] >> 4) * 4:]
        else:
            sp, dp = struct.unpack("!HH", b[ihl:ihl + 4])
            data = b[ihl + 8:]
        if data:
            out.append({"src": src, "dst": dst, "sport": sp, "dport": dp, "data": data,
                        "to_server": dp in (80, 443, 8080, 9000, 53)})
    return out


def _http_reqs(P: list[dict]) -> list[dict]:
    reqs = []
    for p in P:
        if p["to_server"] and re.match(rb"[A-Z]+ ", p["data"]):
            head = p["data"].split(b"\r\n\r\n")[0].decode()
            lines = head.split("\r\n")
            hdr = {k.lower(): v.strip() for k, v in (x.split(":", 1) for x in lines[1:])}
            reqs.append({"src": p["src"], "dport": p["dport"], "uri": lines[0].split()[1],
                         "hdr": hdr, "raw": p["data"]})
    return reqs


def _sni(hello: bytes) -> str:
    """server_name from a TLS ClientHello record (RFC 8446 4.1.2 / RFC 6066 3)."""
    i = 5 + 4 + 2 + 32                       # record hdr, handshake hdr, version, random
    i += 1 + hello[i]                        # session id
    i += 2 + struct.unpack("!H", hello[i:i + 2])[0]   # cipher suites
    i += 1 + hello[i]                        # compression methods
    end = i + 2 + struct.unpack("!H", hello[i:i + 2])[0]
    i += 2
    while i < end:
        typ, ln = struct.unpack("!HH", hello[i:i + 4])
        if typ == 0:                         # server_name: list len, name type, name len
            nlen = struct.unpack("!H", hello[i + 7:i + 9])[0]
            return hello[i + 9:i + 9 + nlen].decode()
        i += 4 + ln
    return ""


def _qname(dns: bytes) -> str:
    i, labels = 12, []
    while dns[i]:
        labels.append(dns[i + 1:i + 1 + dns[i]].decode())
        i += 1 + dns[i]
    return ".".join(labels)


def _predict(cid: str) -> dict[int, int]:
    p = ds.SURI_PLAN[cid]
    P = _payloads(p["packets"])
    R = _http_reqs(P)
    n_resp = sum(1 for x in P if not x["to_server"] and x["data"].startswith(b"HTTP/"))
    if cid == "uri-normalized":
        return {1001: sum("/admin/" in unquote(r["uri"]) for r in R),
                1002: sum(b"/admin/" in x["data"] for x in P)}
    if cid == "host-case":
        return {1011: sum("files.corp.example" in r["hdr"]["host"].lower() for r in R),
                1012: 0}  # content with capitals in a lowercased buffer: rule refused
    if cid == "port-vs-applayer":
        return {1021: sum(x["dport"] == 80 and b"GET " in x["data"] for x in P),
                1022: sum(r["raw"].startswith(b"GET ") for r in R)}
    if cid == "nocase":
        d = [x["data"] for x in P if x["to_server"]]
        return {1031: sum(b"X-Export-Token" in x for x in d),
                1032: sum(b"x-export-token" in x.lower() for x in d)}
    if cid == "depth":
        d = [x["data"] for x in P if x["to_server"]]
        return {1041: sum(x.startswith(b"PK\x03\x04") for x in d),
                1042: sum(b"PK\x03\x04" in x for x in d)}
    if cid == "distance-within":
        hits = 0
        for x in P:
            i = x["data"].find(b"user=")
            j = x["data"].find(b"&role=admin", i + 5)
            hits += i >= 0 and j >= 0 and (j + len(b"&role=admin")) - (i + 5) <= 20
        return {1051: hits}
    if cid == "flow-direction":
        return {1061: sum(x["to_server"] and b"BEGIN-EXPORT" in x["data"] for x in P)}
    if cid == "dsize":
        return {1071: sum(x["to_server"] and len(x["data"]) > 1000 for x in P)}
    if cid == "threshold-limit":
        return {1081: min(1, sum("/api/export" in r["uri"] for r in R))}
    if cid == "threshold-count":
        return {1091: sum("/api/export" in r["uri"] for r in R) // 3}
    if cid == "pass-rule":
        return {1102: sum("/api/export" in r["uri"] and r["src"] != "10.20.0.2" for r in R)}
    if cid == "negated-content":
        no_ua = sum("user-agent" not in r["hdr"] for r in R)
        return {1111: no_ua + n_resp, 1112: no_ua}
    if cid == "ip-negation":
        net = ipaddress.ip_network("10.20.0.0/24")
        return {1121: sum(ipaddress.ip_address(r["src"]) not in net for r in R)}
    if cid == "bidirectional":
        return {1131: sum(x["dst"] == "10.20.0.1" and b"HEALTH-CHECK" in x["data"] for x in P),
                1132: sum(b"HEALTH-CHECK" in x["data"] for x in P)}
    if cid == "sni-endswith":
        return {1141: sum(_sni(x["data"]).endswith(".files-share.example") for x in P
                          if x["dport"] == 443)}
    if cid == "dns-case":
        name = _qname(next(x["data"] for x in P if x["dport"] == 53))
        return {1151: int("update.vendor.example" in name),
                1152: int("update.vendor.example" in name.lower())}
    if cid == "ua-startswith":
        return {1161: sum(r["hdr"].get("user-agent", "").startswith("curl/") for r in R)}
    if cid == "uri-query":
        return {1171: sum("debug=true" in unquote(r["uri"]) for r in R)}
    raise AssertionError(cid)


def test_suricata(cases: list[ds.DetCase], ledger: dict) -> None:
    for cid in ds.SURI_PLAN:
        want = {k: v for k, v in _predict(cid).items() if v}
        got = {int(k): v for k, v in ledger["suricata"][cid]["counts"].items()}
        assert want == got, (cid, want, got)
        a = _case(cases, f"v3-det-suri-{cid}").answer
        if want:
            for sid, n in want.items():
                assert f"sid {sid} (" in a.split("**")[1], (cid, sid)
                assert (f"×{n}" in a) == (n > 1), (cid, sid, n)
        else:
            assert a.startswith("**No alerts.**"), cid
    assert any("error parsing signature" in w for w in ledger["suricata"]["host-case"]["warnings"])
    assert "refuses to load" in _case(cases, "v3-det-suri-host-case").answer


# -- regex -----------------------------------------------------------------------------

def test_regex(cases: list[ds.DetCase], ledger: dict) -> None:
    for cid, p in ds.REGEX_PLAN.items():
        r = ledger["regex"][cid]
        c = _case(cases, f"v3-det-re-{cid}")
        for eng in p["engines"]:
            if eng not in ("py", "py-m"):
                continue
            try:
                rx = re.compile(p["pattern"], re.M if eng == "py-m" else 0)
            except re.error:
                assert "error" in r[eng] and "**error**" in c.answer
                continue
            if p.get("capture"):
                m = rx.search(p["samples"][0])
                assert r[eng]["capture"] == m.group(1)  # type: ignore[union-attr]
                assert f"captures `{m.group(1)}`" in c.answer  # type: ignore[union-attr]
            elif p.get("show_found"):
                assert r[eng]["found"] == [m.group(0) for s in p["samples"] if (m := rx.search(s))]
            elif "\n" in p["samples"][0]:
                assert r[eng]["matches"] == [m.group(0) for m in rx.finditer(p["samples"][0])]
            else:
                assert r[eng]["matches"] == [s for s in p["samples"] if rx.search(s)], cid
    # flavour semantics, from the documentation rather than the engines
    assert ledger["regex"]["digit-flavour"]["ere"]["matches"] == ["port=dd"]  # ERE: \d is 'd'
    assert ledger["regex"]["digit-flavour"]["pcre"]["matches"] == ["port=4444"]
    assert ledger["regex"]["case"]["ere"]["matches"] == ["curl/8.5.0"]
    assert len(ledger["regex"]["case"]["ere-i"]["matches"]) == 3
    assert all("error" in v for v in ledger["regex"]["backslash-path"].values())
    assert set(range(ord("A"), ord("z") + 1)) >= {ord(ch) for ch in "[\\]^_`"}


# -- jq --------------------------------------------------------------------------------

def _truthy(v: object) -> bool:
    return v is not None and v is not False  # jq: only false and null are falsy


def _jq_expect(cid: str) -> list[str]:
    E = ds.EVENTS

    def name(e: dict) -> str:
        return str(e["eventName"])

    if cid == "null-vs-missing":
        return [name(e) for e in E if e.get("errorCode") is None]
    if cid == "has-key":
        return [name(e) for e in E if "errorCode" not in e]
    if cid == "string-contains":
        return [e["eventTime"] for e in E if "admin" in e["userIdentity"]["arn"]]
    if cid == "array-contains":  # every arg element is a substring of some input element
        return [name(e) for e in E
                if any("Admin" in x for x in [(e.get("requestParameters") or {})
                                               .get("policyArn") or ""])]
    if cid == "alt-operator":
        return [f"{name(e)}: mfa={'true' if e.get('mfaUsed') else 'unknown'}" for e in E]
    if cid == "truthy-zero":
        return [e["eventTime"] for e in E
                if _truthy(e["tags"].index("prod") if "prod" in e["tags"] else None)]
    if cid == "number-vs-string":
        return [e["eventTime"] for e in E if e["port"] == 443 and not isinstance(e["port"], str)]
    if cid == "time-compare":
        return [name(e) for e in E if e["eventTime"] > "2026-03-02T10:04:00Z"]
    if cid == "test-case":
        return [name(e) for e in E if re.search("ops-admin", e["userIdentity"]["arn"])]
    if cid == "test-icase":
        return [name(e) for e in E if re.search("ops-admin", e["userIdentity"]["arn"], re.I)]
    if cid == "length-null":
        return [f"{name(e)} {len(e['tags'])} {len(e.get('requestParameters') or {})}" for e in E]
    if cid == "select-array":
        return [str(len(E))] * sum(e["eventName"] == "CreateAccessKey" for e in E)
    raise AssertionError(cid)


def test_jq(cases: list[ds.DetCase], ledger: dict) -> None:
    for cid in ds.JQ_PLAN:
        want = _jq_expect(cid)
        assert ledger["jq"][cid]["output"] == want, (cid, want, ledger["jq"][cid]["output"])
        a = _case(cases, f"v3-det-jq-{cid}").answer
        block = a.split("jq prints:\n```\n", 1)[1].split("\n```", 1)[0]
        assert block == ("\n".join(want) or "(nothing)"), (cid, block)
    # the time-compare event really is after 10:04 UTC (10:05:01), yet sorts before it
    import datetime as dt
    t = dt.datetime.fromisoformat(ds.EVENTS[2]["eventTime"]).astimezone(dt.UTC)
    assert t > dt.datetime(2026, 3, 2, 10, 4, tzinfo=dt.UTC)
    assert ds.EVENTS[2]["eventTime"] < "2026-03-02T10:04:00Z"


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[ds.DetCase]) -> None:
    banned = [r"sigma", r"yara", r"powershell", r"lolbin", r"living off the land",
              r"parent", r"pyramid", r"kerberoast", r"\b4769\b", r"\brc4\b",
              r"false positive", r"false negative", r"\btuning\b", r"\bttps?\b", r"lsass",
              r"dcsync", r"spray", r"initial access", r"psexec", r"web ?shell"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-det-")]
    assert len(excluded) == 7 and not ids & set(excluded)
    assert "train-det-kql-newservice" in ids
    fam = build_report(result)["mixture"]["detection_engineering"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_distance_is_described_as_a_search_start(cases: list[ds.DetCase], ledger: dict) -> None:
    """Suricata's docs: distance "only determines where Suricata will start looking"."""
    assert ledger["checks"]["suricata-docs:distance-is-a-search-start"]
    a = next(c for c in cases if c.id == "v3-det-suri-distance-within").answer
    assert "to start right after" not in a
    assert "only sets where the search" in a and "bytes in between are allowed" in a
