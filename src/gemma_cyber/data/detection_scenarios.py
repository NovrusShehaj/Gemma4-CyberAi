"""Detection-engineering scenarios for the sft_v0.3 detection_engineering family.

Every verdict an answer states comes from a real engine (scripts/build_detection_ledger.py →
data/knowledge/detection_ledger.json):

* **Suricata 7** reads packet captures built here (complete TCP sessions, a TLS ClientHello,
  DNS) with the scenario's rules; the answers report which signatures alerted and any rule
  the engine refused to load;
* **regular expressions** run in Python `re` and in GNU grep's ERE (`grep -E`) and PCRE
  (`grep -P`) — detection content is often written for one flavour and run in another;
* **jq** 1.7 runs the scenario's filter over JSON audit events.

The benchmark's detection items (`RESERVED`) are not taught here.
"""

from __future__ import annotations

import json
import random
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gemma_cyber.data import network_scenarios as ns

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/detection_ledger.json"

RESERVED: dict[str, str] = {
    "v1 det-0001 / v2 det-0101": "what Sigma is, vendor-agnostic rule formats",
    "v1 det-0002 / v2 det-0102": "what YARA is for",
    "v2 det-0103": "alerting on any PowerShell use, and how to sharpen it",
    "v2 det-0104": "the false-positive / false-negative trade-off of tuning",
    "v2 det-0105": "behavioural detection of living-off-the-land binaries",
    "v2 det-0106": "Kerberoasting via 4769 and RC4",
    "v2 det-0107": "the Pyramid of Pain",
    "v2 det-0108": "validating a detection before rollout",
}

C, S, EXT = "10.20.0.2", "10.20.0.1", "198.51.100.20"


@dataclass
class DetCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_detection_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"detection ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# traffic (complete sessions, written as Ethernet pcaps by the ledger builder)
# ----------------------------------------------------------------------------------

def session(c: str, s: str, cport: int, sport: int, client: list[bytes],
            server: list[bytes]) -> list[bytes]:
    F = ns.F
    pk = []
    cs, ss = 1000, 5000
    pk.append(ns._ip4(c, s, 6, ns._tcp(c, s, cport, sport, cs, 0, F["SYN"], 64240, ns.SYN_OPTS)))
    pk.append(ns._ip4(s, c, 6, ns._tcp(s, c, sport, cport, ss, cs + 1, F["SYN"] | F["ACK"], 65160,
                                       ns.SYN_OPTS)))
    cs, ss = cs + 1, ss + 1
    pk.append(ns._ip4(c, s, 6, ns._tcp(c, s, cport, sport, cs, ss, F["ACK"], 502)))
    for d in client:
        pk.append(ns._ip4(c, s, 6, ns._tcp(c, s, cport, sport, cs, ss, F["PSH"] | F["ACK"], 502,
                                           b"", d)))
        cs += len(d)
        pk.append(ns._ip4(s, c, 6, ns._tcp(s, c, sport, cport, ss, cs, F["ACK"], 509)))
    for d in server:
        pk.append(ns._ip4(s, c, 6, ns._tcp(s, c, sport, cport, ss, cs, F["PSH"] | F["ACK"], 509,
                                           b"", d)))
        ss += len(d)
        pk.append(ns._ip4(c, s, 6, ns._tcp(c, s, cport, sport, cs, ss, F["ACK"], 502)))
    pk.append(ns._ip4(c, s, 6, ns._tcp(c, s, cport, sport, cs, ss, F["FIN"] | F["ACK"], 502)))
    pk.append(ns._ip4(s, c, 6, ns._tcp(s, c, sport, cport, ss, cs + 1, F["FIN"] | F["ACK"], 509)))
    pk.append(ns._ip4(c, s, 6, ns._tcp(c, s, cport, sport, cs + 1, ss + 1, F["ACK"], 502)))
    return pk


def client_hello(sni: str) -> bytes:
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", 4) + b"\x13\x01\x00\x2f"
            + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def http_get(path: str, host: str, ua: str | None = "curl/8.5.0", extra: str = "") -> bytes:
    h = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n" + (f"User-Agent: {ua}\r\n" if ua else "")
    return (h + extra + "\r\n").encode()


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok"


def dns_query(name: str, qid: int = 0x2B10) -> list[bytes]:
    return [ns._ip4(C, S, 17, ns._udp(C, S, 53001, 53, ns._dns_query(qid, name, 1)))]


#: id -> rules, traffic description shown in the prompt, packets, expected sids
def _suri() -> dict[str, dict[str, Any]]:
    req_admin = http_get("/%61dmin/export", "files.corp.example")
    plan: dict[str, dict[str, Any]] = {
        "uri-normalized": {
            "rules": ['alert http any any -> any any (msg:"admin path (http.uri)"; http.uri; '
                      'content:"/admin/"; sid:1001;)',
                      'alert tcp any any -> any any (msg:"admin path (raw)"; content:"/admin/"; '
                      'sid:1002;)'],
            "traffic": "an HTTP request `GET /%61dmin/export HTTP/1.1` to port 80",
            "packets": session(C, S, 50000, 80, [req_admin], [OK]), "want": [1001]},
        "host-case": {
            "rules": ['alert http any any -> any any (msg:"host lc"; http.host; '
                      'content:"files.corp.example"; sid:1011;)',
                      'alert http any any -> any any (msg:"host mixed"; http.host; '
                      'content:"Files.Corp.Example"; sid:1012;)'],
            "traffic": "an HTTP request with the header `Host: Files.Corp.Example`",
            "packets": session(C, S, 50001, 80, [http_get("/", "Files.Corp.Example")], [OK]),
            "want": [1011]},
        "port-vs-applayer": {
            "rules": ['alert tcp any any -> any 80 (msg:"GET to port 80"; content:"GET "; '
                      'sid:1021;)',
                      'alert http any any -> any any (msg:"any HTTP GET"; http.method; '
                      'content:"GET"; sid:1022;)'],
            "traffic": "an HTTP GET to a web server listening on port **8080**",
            "packets": session(C, S, 50002, 8080, [http_get("/status", "app.corp.example")], [OK]),
            "want": [1022]},
        "nocase": {
            "rules": ['alert tcp any any -> any 9000 (msg:"token header"; content:"X-Export-Token"; '
                      'sid:1031;)',
                      'alert tcp any any -> any 9000 (msg:"token header nocase"; '
                      'content:"X-Export-Token"; nocase; sid:1032;)'],
            "traffic": "a client on TCP 9000 sending `x-export-token: 7f3e` (lower case)",
            "packets": session(C, S, 50003, 9000, [b"x-export-token: 7f3e\r\n"], []),
            "want": [1032]},
        "depth": {
            "rules": ['alert tcp any any -> any 9000 (msg:"zip at start"; content:"PK|03 04|"; '
                      'depth:4; sid:1041;)',
                      'alert tcp any any -> any 9000 (msg:"zip anywhere"; content:"PK|03 04|"; '
                      'sid:1042;)'],
            "traffic": "a client on TCP 9000 sending `UPLOAD name=q3.zip size=2201\\n` followed by "
                       "the bytes `PK\\x03\\x04...`",
            "packets": session(C, S, 50004, 9000,
                               [b"UPLOAD name=q3.zip size=2201\nPK\x03\x04\x14\x00\x00\x00"], []),
            "want": [1042]},
        "distance-within": {
            "rules": ['alert tcp any any -> any 9000 (msg:"role near user"; content:"user="; '
                      'content:"&role=admin"; distance:0; within:20; sid:1051;)'],
            "traffic": "two clients on TCP 9000: one sends `user=bob&role=admin`, the other "
                       "`user=bob&display=Robert%20Example%20Jr&role=admin`",
            "packets": session(C, S, 50005, 9000, [b"user=bob&role=admin\n"], [])
            + session(C, S, 50006, 9000, [b"user=bob&display=Robert%20Example%20Jr&role=admin\n"],
                      []),
            "want": [1051], "count": 1},
        "flow-direction": {
            "rules": ['alert tcp any any -> any any (msg:"export marker to server"; '
                      'flow:established,to_server; content:"BEGIN-EXPORT"; sid:1061;)'],
            "traffic": "on TCP 9000 the **server** sends `BEGIN-EXPORT 42 rows`; in a second "
                       "session the **client** sends it",
            "packets": session(C, S, 50007, 9000, [b"HELLO\n"], [b"BEGIN-EXPORT 42 rows\n"])
            + session(C, S, 50008, 9000, [b"BEGIN-EXPORT 42 rows\n"], []),
            "want": [1061], "count": 1},
        "dsize": {
            "rules": ['alert tcp any any -> any 9000 (msg:"big segment"; flow:to_server; '
                      'dsize:>1000; sid:1071;)'],
            "traffic": "a client on TCP 9000 sending 1,600 bytes as two segments of 800 bytes "
                       "each",
            "packets": session(C, S, 50009, 9000, [b"A" * 800, b"B" * 800], []),
            "want": []},
        "threshold-limit": {
            "rules": ['alert http any any -> any any (msg:"export API"; http.uri; '
                      'content:"/api/export"; threshold:type limit, track by_src, count 1, '
                      'seconds 60; sid:1081;)'],
            "traffic": "five HTTP requests for `/api/export` from 10.20.0.2 within a few seconds",
            "packets": [p for i in range(5) for p in session(
                C, S, 50100 + i, 80, [http_get(f"/api/export?page={i}", "files.corp.example")],
                [OK])],
            "want": [1081], "count": 1},
        "threshold-count": {
            "rules": ['alert http any any -> any any (msg:"export API x3"; http.uri; '
                      'content:"/api/export"; threshold:type threshold, track by_src, count 3, '
                      'seconds 60; sid:1091;)'],
            "traffic": "five HTTP requests for `/api/export` from 10.20.0.2 within a few seconds",
            "packets": [p for i in range(5) for p in session(
                C, S, 50110 + i, 80, [http_get(f"/api/export?page={i}", "files.corp.example")],
                [OK])],
            "want": [1091], "count": 1},
        "pass-rule": {
            "rules": ['pass http 10.20.0.2 any -> any any (msg:"backup host allowed"; sid:1101;)',
                      'alert http any any -> any any (msg:"export API"; http.uri; '
                      'content:"/api/export"; sid:1102;)'],
            "traffic": "an HTTP request for `/api/export` from 10.20.0.2",
            "packets": session(C, S, 50120, 80, [http_get("/api/export", "files.corp.example")],
                               [OK]),
            "want": []},
        "negated-content": {
            "rules": ['alert http any any -> any any (msg:"no user agent"; '
                      'http.header; content:!"User-Agent"; sid:1111;)',
                      'alert http any any -> any any (msg:"request without user agent"; '
                      'flow:established,to_server; http.header; content:!"User-Agent"; '
                      'sid:1112;)'],
            "traffic": "two HTTP requests: one with `User-Agent: curl/8.5.0`, one with no "
                       "User-Agent header",
            "packets": session(C, S, 50121, 80, [http_get("/a", "files.corp.example")], [OK])
            + session(C, S, 50122, 80, [http_get("/b", "files.corp.example", ua=None)], [OK]),
            "want": [1111, 1112], "count": 4},
        "ip-negation": {
            "rules": ['alert http !10.20.0.0/24 any -> any any (msg:"export from outside"; '
                      'http.uri; content:"/api/export"; sid:1121;)'],
            "traffic": "`/api/export` requested once from 10.20.0.2 and once from 198.51.100.20",
            "packets": session(C, S, 50123, 80, [http_get("/api/export", "files.corp.example")],
                               [OK])
            + session(EXT, S, 50124, 80, [http_get("/api/export", "files.corp.example")], [OK]),
            "want": [1121], "count": 1},
        "bidirectional": {
            "rules": ['alert tcp any any -> 10.20.0.1 9000 (msg:"marker one-way"; '
                      'content:"HEALTH-CHECK"; sid:1131;)',
                      'alert tcp any any <> 10.20.0.1 9000 (msg:"marker both ways"; '
                      'content:"HEALTH-CHECK"; sid:1132;)'],
            "traffic": "a client sends `HEALTH-CHECK` to 10.20.0.1:9000 and the server echoes "
                       "`HEALTH-CHECK ok` back",
            "packets": session(C, S, 50125, 9000, [b"HEALTH-CHECK\n"], [b"HEALTH-CHECK ok\n"]),
            "want": [1131, 1132], "count": 3},
        "sni-endswith": {
            "rules": ['alert tls any any -> any any (msg:"file share SNI"; tls.sni; '
                      'content:".files-share.example"; endswith; sid:1141;)'],
            "traffic": "two TLS ClientHellos, with SNI `eu.files-share.example` and "
                       "`eu.files-share.example.cdn-edge.example`",
            "packets": session(C, S, 50126, 443, [client_hello("eu.files-share.example")], [])
            + session(C, S, 50127, 443,
                      [client_hello("eu.files-share.example.cdn-edge.example")], []),
            "want": [1141], "count": 1},
        "dns-case": {
            "rules": ['alert dns any any -> any any (msg:"update host"; dns.query; '
                      'content:"update.vendor.example"; sid:1151;)',
                      'alert dns any any -> any any (msg:"update host nocase"; dns.query; '
                      'content:"update.vendor.example"; nocase; sid:1152;)'],
            "traffic": "a DNS query for `Update.Vendor.Example`",
            "packets": dns_query("Update.Vendor.Example"), "want": [1152]},
        "ua-startswith": {
            "rules": ['alert http any any -> any any (msg:"curl client"; http.user_agent; '
                      'content:"curl/"; startswith; sid:1161;)'],
            "traffic": "two requests, with `User-Agent: curl/8.5.0` and `User-Agent: "
                       "Mozilla/5.0 (compatible; curl/8.5.0)`",
            "packets": session(C, S, 50128, 80, [http_get("/x", "files.corp.example")], [OK])
            + session(C, S, 50129, 80, [http_get("/y", "files.corp.example",
                                                 ua="Mozilla/5.0 (compatible; curl/8.5.0)")],
                      [OK]),
            "want": [1161], "count": 1},
        "uri-query": {
            "rules": ['alert http any any -> any any (msg:"debug flag"; http.uri; '
                      'content:"debug=true"; sid:1171;)'],
            "traffic": "an HTTP request `GET /api/report?id=7&debug=true`",
            "packets": session(C, S, 50130, 80, [http_get("/api/report?id=7&debug=true",
                                                          "files.corp.example")], [OK]),
            "want": [1171]},
    }
    return plan


SURI_PLAN = _suri()

SURI_WHY: dict[str, str] = {
    "uri-normalized": "`http.uri` is the *normalized* URI: Suricata decodes `%61` to `a` "
                      "before matching, so the sticky-buffer rule sees `/admin/`. The raw "
                      "`content` rule looks at the bytes on the wire, `/%61dmin/`, and misses — "
                      "encode one character and a raw-payload match is defeated",
    "host-case": "Suricata lowercases the `http.host` buffer, so the lower-case content "
                 "matches whatever case the client sent. The rule with capitals isn't just "
                 "ineffective: Suricata refuses to load it, so sid 1012 never ran. Write host "
                 "content in lower case, and read the engine's load errors after every "
                 "rule change",
    "port-vs-applayer": "`alert tcp ... -> any 80` only looks at port 80, so HTTP on 8080 "
                        "slips past it; `alert http` uses Suricata's protocol detection and "
                        "fires on whatever port HTTP is spoken",
    "nocase": "`content` is case-sensitive unless `nocase` is added; header names are "
              "case-insensitive in HTTP, so the case-sensitive rule misses a client that "
              "sends them in lower case",
    "depth": "`depth:4` restricts the match to the first 4 bytes of the payload, but the zip "
             "signature comes after a text header, so only the unanchored rule fires",
    "distance-within": "`distance:0` only sets where the search for `&role=admin` starts — "
                       "right after `user=`; bytes in between are allowed (here `bob`). "
                       "`within:20` is the limit: the whole match must end within 20 bytes of "
                       "`user=`. The padded display name pushes it out of range, so only the "
                       "first client alerts",
    "flow-direction": "`flow:to_server` only inspects data sent by the client; the same "
                      "marker sent by the server is ignored, so only the second session "
                      "alerts",
    "dsize": "`dsize` tests the payload size of a *single packet*, not the stream: two "
             "800-byte segments never exceed 1000, so 1,600 bytes pass silently. Use stream "
             "or app-layer keywords for totals",
    "threshold-limit": "`type limit, count 1, seconds 60` alerts on the first match per "
                       "source and then stays quiet for the rest of the 60 seconds — five "
                       "requests, one alert",
    "threshold-count": "`type threshold, count 3` alerts once for every 3 matches in the "
                       "window: the 3rd request alerts, the 4th and 5th don't reach the next "
                       "multiple — five requests, one alert",
    "pass-rule": "A `pass` rule that matches stops all later inspection of that flow, and by "
                 "default pass is applied before alert — so the export request from the "
                 "allowed host raises nothing. Keep pass rules narrow: this one exempts "
                 "everything 10.20.0.2 does over HTTP",
    "negated-content": "`http.header` covers request *and* response headers. sid 1111 has no "
                       "direction, so its negated content also matches every response — which "
                       "never carries a User-Agent — and fires on both responses as well as the "
                       "header-less request. sid 1112 adds `flow:established,to_server` and fires "
                       "only on the request that really lacks the header",
    "ip-negation": "`!10.20.0.0/24` means any source outside that network; the internal "
                   "client is excluded and the request from 198.51.100.20 alerts",
    "bidirectional": "`->` matches only traffic to 10.20.0.1:9000, so it fires on the "
                     "client's message; `<>` matches either direction, so it fires on both the "
                     "message and the echo",
    "sni-endswith": "`endswith` anchors the content to the end of the SNI buffer: "
                    "`eu.files-share.example` ends with `.files-share.example`, the "
                    "look-alike that only contains it does not",
    "dns-case": "The `dns.query` buffer keeps the case the client used; DNS names are "
                "case-insensitive, so without `nocase` a client writing capitals evades the "
                "rule",
    "ua-startswith": "`startswith` anchors the content to the beginning of the User-Agent; "
                     "a browser-style string that merely mentions curl later doesn't match",
    "uri-query": "`http.uri` includes the query string, so parameters can be matched there "
                 "(Suricata also offers `http.uri.raw` for the undecoded form)",
}


def _rules_block(p: dict[str, Any]) -> str:
    return "\n".join(p["rules"])


def _suri_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> DetCase:
    r = L["suricata"][cid]
    prompt = (f"Suricata rules:\n```\n{_rules_block(p)}\n```\nTraffic: {p['traffic']}.\n"
              + _pick(rng, ["Which rules alert, and why?", "Which signatures fire?",
                            "What does Suricata report?"]))
    alerts = r["alerts"]
    counts = r["counts"]
    sids = sorted(set(alerts))
    if sids:
        head = "**Alerts: " + ", ".join(
            f"sid {s} ({next(x for x in p['rules'] if f'sid:{s};' in x).split('msg:\"')[1].split('\"')[0]})"
            + (f" ×{counts[str(s)]}" if counts[str(s)] > 1 else "") for s in sids) + ".**"
    else:
        head = "**No alerts.**"
    silent = [int(x.split("sid:")[1].split(";")[0]) for x in p["rules"]
              if int(x.split("sid:")[1].split(";")[0]) not in sids]
    tail = (f" Silent: {', '.join(f'sid {s}' for s in silent)}." if silent and sids else "")
    warn = ("\n\nSuricata's output while loading the rules:\n```\n" + "\n".join(r["warnings"])
            + "\n```" if r.get("warnings") else "")
    a = f"{head}{tail} {SURI_WHY[cid][0].upper()}{SURI_WHY[cid][1:]}.{warn}"
    return DetCase(f"v3-det-suri-{cid}", "suricata", cid, prompt, a,
                   {"alerts": sids, "counts": counts},
                   "advanced" if cid in ("uri-normalized", "dsize", "threshold-count",
                                         "pass-rule", "distance-within", "host-case")
                   else "intermediate")


# ----------------------------------------------------------------------------------
# 2. regular expressions across flavours
# ----------------------------------------------------------------------------------

#: id -> pattern, flavours to run (py / ere / pcre), case-insensitive?, samples, question
REGEX_PLAN: dict[str, dict[str, Any]] = {
    "unescaped-dot": {"pattern": r"update.vendor.example", "engines": ["py", "ere"],
                      "samples": ["update.vendor.example", "update-vendor.example",
                                  "updatexvendor.example"],
                      "ask": "The rule should match the vendor's update host only."},
    "suffix-anchor": {"pattern": r"vendor\.example$", "engines": ["py", "ere"],
                      "samples": ["vendor.example", "cdn.vendor.example", "evilvendor.example",
                                  "vendor.example.attacker.example"],
                      "ask": "It is meant to match the vendor's domain and its subdomains."},
    "suffix-fixed": {"pattern": r"(^|\.)vendor\.example$", "engines": ["py", "ere"],
                     "samples": ["vendor.example", "cdn.vendor.example", "evilvendor.example",
                                 "vendor.example.attacker.example"],
                     "ask": "Is this version right?"},
    "alternation": {"pattern": r"^admin|root$", "engines": ["py", "ere"],
                    "samples": ["admin", "root", "administrator-backup", "chroot", "sysadmin"],
                    "ask": "It should flag exactly the user names `admin` and `root`."},
    "greedy": {"pattern": r"user=(.*) ", "engines": ["py", "pcre"], "capture": True,
               "samples": ["ts=09:14 user=dana action=login src=10.20.0.15 result=ok"],
               "ask": "What does the capture group hold?"},
    "lazy": {"pattern": r"user=(.*?) ", "engines": ["py", "pcre"], "capture": True,
             "samples": ["ts=09:14 user=dana action=login src=10.20.0.15 result=ok"],
             "ask": "And with `.*?`?"},
    "word-boundary": {"pattern": r"\bpass\b", "engines": ["py", "pcre"],
                      "samples": ["pass", "pass-reset", "password", "bypass", "pass_reset"],
                      "ask": "It should match the standalone word `pass`."},
    "class-range": {"pattern": r"^[A-z]+$", "engines": ["py", "ere"],
                    "samples": ["Dana", "svc_backup", "admin^", "j[ack]", "Oscar7"],
                    "ask": "It should accept letters only."},
    "digit-flavour": {"pattern": r"port=\d+", "engines": ["py", "ere", "pcre"],
                      "samples": ["port=4444", "port=dd"],
                      "ask": "The same pattern runs in Python, `grep -E` and `grep -P`. Do they "
                             "agree?"},
    "backslash-path": {"pattern": "C:\\Users\\Public\\", "engines": ["py", "ere", "pcre"],
                       "samples": ["C:\\Users\\Public\\x.exe"],
                       "ask": "Written to match files under `C:\\Users\\Public\\`. What happens?"},
    "case": {"pattern": r"curl/", "engines": ["py", "ere"], "icase_too": True,
             "samples": ["curl/8.5.0", "Curl/8.5.0", "CURL/7.68"],
             "ask": "Which user agents does it catch — and with `-i`?"},
    "ip-loose": {"pattern": r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "engines": ["py", "pcre"],
                 "show_found": True,
                 "samples": ["10.20.0.15", "999.1.2.3", "version 1.2.3.4567", "1234.5.6.7"],
                 "ask": "It is used to pull IPv4 addresses out of log lines."},
    "multiline": {"pattern": r"^ERROR", "engines": ["py", "py-m"],
                  "samples": ["INFO start\nERROR disk full\nINFO done"],
                  "ask": "Applied to a whole log buffer at once: does it find the error line?"},
}

REGEX_WHY: dict[str, str] = {
    "unescaped-dot": "An unescaped `.` matches any character, so `update-vendor.example` and "
                     "`updatexvendor.example` — look-alike names an attacker could use — match too. Escape "
                     "the dots: `update\\.vendor\\.example`, and anchor it",
    "suffix-anchor": "`$` anchors only the end: `evilvendor.example` ends with "
                     "`vendor.example` as well. The pattern needs a label boundary before "
                     "`vendor`",
    "suffix-fixed": "`(^|\\.)` requires either the start of the string or a dot before "
                    "`vendor`, so the look-alike `evilvendor.example` no longer matches and "
                    "the appended-domain trick never did",
    "alternation": "`|` has the lowest precedence: this is `(^admin)` OR `(root$)`, so any "
                   "name starting with admin or ending with root matches. Group it: "
                   "`^(admin|root)$`",
    "greedy": "`.*` is greedy: it runs to the *last* space it can, swallowing the following "
              "fields",
    "lazy": "`.*?` is lazy: it stops at the first space, which is what was meant. Better "
            "still, match the field's own characters: `user=([^ ]+)`",
    "word-boundary": "`\\b` sits between a word character and a non-word character, and `-` "
                     "is a non-word character, so `pass-reset` matches; `_` is a word "
                     "character, so `pass_reset` doesn't",
    "class-range": "`A-z` spans ASCII 65–122, which includes `[ \\ ] ^ _` and the backtick "
                   "between `Z` and `a`; use `[A-Za-z]`",
    "digit-flavour": "`\\d` is a digit in Python and PCRE, but POSIX ERE has no `\\d`: GNU "
                     "grep -E reads it as a literal `d`, silently, so the same rule means "
                     "something else in another engine",
    "backslash-path": "A backslash is an escape character in every regex flavour, so here all "
                      "three engines reject the pattern, each for its own reason — and a rule "
                      "that doesn't compile matches nothing at all. Escape every backslash: "
                      "`C:\\\\Users\\\\Public\\\\`, and make sure the rule loads in the "
                      "engine that will run it",
    "case": "Matching is case-sensitive by default; tools change their User-Agent case "
            "freely, so add `-i` (or `(?i)`) for header values",
    "ip-loose": "`\\d{1,3}` accepts 999, and without anchors or boundaries it also finds "
                "address-shaped pieces inside longer numbers. Add `\\b`, then validate each "
                "octet (≤255) in code",
    "multiline": "`^` means start of the *string* unless multi-line mode is on; with "
                 "`re.MULTILINE` (or `(?m)`) it matches at the start of every line",
}


def _regex_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> DetCase:
    r = L["regex"][cid]
    samples = "\n".join(p["samples"])
    eng = {"py": "Python `re.search`", "ere": "`grep -E`", "pcre": "`grep -P`",
           "py-m": "Python with `re.MULTILINE`"}
    prompt = (f"A detection uses the regular expression `{p['pattern']}`.\nInput"
              + (" lines" if len(p["samples"]) > 1 else "") + f":\n```\n{samples}\n```\n"
              + p["ask"])
    lines = []
    for e in p["engines"]:
        res = r[e]
        if res.get("error"):
            lines.append(f"- {eng[e]}: **error** — `{res['error']}`")
            continue
        if p.get("capture"):
            lines.append(f"- {eng[e]}: captures `{res['capture']}`")
        elif p.get("show_found"):
            lines.append(f"- {eng[e]}: finds " + ", ".join(f"`{x}`" for x in res["found"]))
        else:
            hits = res["matches"]
            lines.append(f"- {eng[e]}: matches " + (", ".join(f"`{x}`" for x in hits)
                                                    if hits else "nothing")
                         + (f" (warning: `{res['warning']}`)" if res.get("warning") else ""))
    if p.get("icase_too"):
        lines.append("- `grep -Ei`: matches " + ", ".join(f"`{x}`" for x in r["ere-i"]["matches"]))
    a = "\n".join(lines) + f"\n\n{REGEX_WHY[cid][0].upper()}{REGEX_WHY[cid][1:]}."
    return DetCase(f"v3-det-re-{cid}", "regex", cid, prompt, a, {"results": r},
                   "advanced" if cid in ("alternation", "digit-flavour", "backslash-path",
                                         "word-boundary", "class-range") else "intermediate")


# ----------------------------------------------------------------------------------
# 3. jq over JSON audit events
# ----------------------------------------------------------------------------------

EVENTS: list[dict[str, Any]] = [
    {"eventTime": "2026-03-02T09:58:12Z", "eventName": "ConsoleLogin",
     "userIdentity": {"arn": "arn:aws:iam::111122223333:user/dana"}, "sourceIPAddress": "10.20.0.15",
     "mfaUsed": True, "tags": ["prod", "finance"], "port": 443},
    {"eventTime": "2026-03-02T10:03:40Z", "eventName": "ConsoleLogin",
     "userIdentity": {"arn": "arn:aws:iam::111122223333:role/badminton-club-site"},
     "sourceIPAddress": "203.0.113.40", "errorCode": "Failed authentication", "mfaUsed": False,
     "tags": ["marketing"], "port": "443"},
    {"eventTime": "2026-03-02T05:05:01-05:00", "eventName": "AttachUserPolicy",
     "userIdentity": {"arn": "arn:aws:iam::111122223333:user/ops-admin"},
     "sourceIPAddress": "10.20.0.22", "errorCode": None,
     "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
     "tags": ["prod"], "port": 22},
    {"eventTime": "2026-03-02T10:07:55Z", "eventName": "CreateAccessKey",
     "userIdentity": {"arn": "arn:aws:iam::111122223333:user/Ops-Admin"},
     "sourceIPAddress": "198.51.100.9", "tags": [], "port": 443},
]

#: id -> filter, question
JQ_PLAN: dict[str, tuple[str, str]] = {
    "null-vs-missing": ('.[] | select(.errorCode == null) | .eventName',
                        "The analyst wants events without an error. Which come out?"),
    "has-key": ('.[] | select(has("errorCode") | not) | .eventName',
                "Compared with `select(.errorCode == null)`, what changes?"),
    "string-contains": ('.[] | select(.userIdentity.arn | contains("admin")) | .eventTime',
                        "Meant to find admin identities. Which events match?"),
    "array-contains": ('.[] | select(.requestParameters.policyArn // "" | [.] | '
                       'contains(["Admin"])) | .eventName',
                       "Does an array `contains` test for whole elements?"),
    "alt-operator": ('.[] | "\\(.eventName): mfa=\\(.mfaUsed // "unknown")"',
                     "Why does the failed login print `unknown`?"),
    "truthy-zero": ('.[] | select(.tags | index("prod")) | .eventTime',
                    "Which events are selected?"),
    "number-vs-string": ('.[] | select(.port == 443) | .eventTime',
                         "Every event logged port 443 or 22. Which ones match?"),
    "time-compare": ('.[] | select(.eventTime > "2026-03-02T10:04:00Z") | .eventName',
                     "Meant to list events after 10:04 UTC. What comes out?"),
    "test-case": ('.[] | select(.userIdentity.arn | test("ops-admin")) | .eventName',
                  "The account appears in two spellings. Which events match?"),
    "test-icase": ('.[] | select(.userIdentity.arn | test("ops-admin"; "i")) | .eventName',
                   "And with the `\"i\"` flag?"),
    "length-null": ('.[] | "\\(.eventName) \\(.tags | length) \\(.requestParameters | length)"',
                    "What do the two `length` values mean for each event?"),
    "select-array": ('select(.[].eventName == "CreateAccessKey") | length',
                     "Meant to count CreateAccessKey events. What does it print?"),
}

JQ_WHY: dict[str, str] = {
    "null-vs-missing": "`.errorCode == null` is true both when the key is absent and when it "
                       "is present with value `null`, so the successful login, the policy "
                       "attachment (explicit `null`) and the key creation (no key) all pass",
    "has-key": "`has(\"errorCode\") | not` is only true when the key is absent: the event "
               "with an explicit `\"errorCode\": null` drops out. Decide which you mean — "
               "logs from different producers disagree",
    "string-contains": "On strings, `contains` is a substring test and is case-sensitive: "
                       "`badminton-club-site` contains `admin`, while `Ops-Admin` doesn't. "
                       "Compare the parsed user name instead, case-folded",
    "array-contains": "For arrays, `contains` checks that every element of the argument is "
                      "*contained in* some element — and for strings that again means "
                      "substring. `[\"...AdministratorAccess\"] | contains([\"Admin\"])` is "
                      "true. Use `index`, `any(. == x)` or `IN` for whole-element tests",
    "alt-operator": "`a // b` yields `b` when `a` is `false` *or* `null`, so a recorded "
                    "`false` is replaced just like a missing value. Use `if .mfaUsed == null "
                    "then \"unknown\" else .mfaUsed end` to keep `false`",
    "truthy-zero": "In jq only `false` and `null` are falsy; `index` returns `0` when the "
                   "element is first, and `0` is *true*. The test works here only because "
                   "a missing element gives `null` — in Python the first match would vanish",
    "number-vs-string": "`443` and `\"443\"` are different values; one producer logged the "
                        "port as a string. Normalise with `tonumber` (or `tostring`) before "
                        "comparing",
    "time-compare": "String comparison works on timestamps only when every one has the same "
                    "format and offset. `2026-03-02T05:05:01-05:00` is 10:05:01 UTC — after "
                    "10:04 — but as a string `05:05` sorts before `10:04`, so the policy "
                    "attachment is missed. Convert every timestamp to UTC epoch seconds "
                    "first and compare numbers",
    "test-case": "`test` is case-sensitive by default, so `Ops-Admin` is missed",
    "test-icase": "The `\"i\"` flag makes the regex case-insensitive and both spellings "
                  "match — which also shows the account was logged under two spellings",
    "length-null": "`length` is the number of elements for arrays, of keys for objects, and "
                   "`0` for `null` — a missing field and an empty one look the same",
    "select-array": "`.[].eventName == \"CreateAccessKey\"` produces one boolean per event, "
                    "and `select` emits the *whole input* once for each true one — so the "
                    "output is the length of the input array, not a count of matches. Use "
                    "`map(select(.eventName == \"CreateAccessKey\")) | length`",
}


def _jq_case(cid: str, spec: tuple[str, str], L: dict[str, Any], rng: random.Random) -> DetCase:
    flt, ask = spec
    r = L["jq"][cid]
    shown = "[\n" + ",\n".join(" " + json.dumps(e) for e in EVENTS) + "\n]"
    prompt = (f"`events.json` holds four audit events:\n```json\n"
              f"{shown}\n```\nThe detection runs `jq -r '{flt}' "
              f"events.json`. {ask}")
    out = "\n".join(r["output"]) if r["output"] else "(nothing)"
    a = (f"jq prints:\n```\n{out}\n```\n{JQ_WHY[cid][0].upper()}{JQ_WHY[cid][1:]}.")
    return DetCase(f"v3-det-jq-{cid}", "jq", cid, prompt, a, {"output": r["output"]},
                   "advanced" if cid in ("array-contains", "alt-operator", "truthy-zero",
                                         "time-compare", "select-array") else "intermediate")


# ----------------------------------------------------------------------------------

def generate(ledger: dict[str, Any]) -> list[DetCase]:
    cases: list[DetCase] = []
    for cid, p in SURI_PLAN.items():
        cases.append(_suri_case(cid, p, ledger, random.Random(f"det-suri-{cid}")))
    for cid, p in REGEX_PLAN.items():
        cases.append(_regex_case(cid, p, ledger, random.Random(f"det-re-{cid}")))
    for cid, spec in JQ_PLAN.items():
        cases.append(_jq_case(cid, spec, ledger, random.Random(f"det-jq-{cid}")))
    return cases
