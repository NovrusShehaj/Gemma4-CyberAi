"""Network scenarios for the sft_v0.3 network family, decided by real kernels and tools.

Every behaviour an answer states was observed (scripts/build_network_ledger.py →
data/knowledge/network_ledger.json):

* **firewall verdicts** — nftables / iptables rules loaded into a Linux network namespace;
  a client in another namespace connects across a veth pair and records what `connect()`,
  `recv()` or an ICMP echo actually returned; rule counters and a packet capture show what
  crossed the wire;
* **packet decoding** — packets built byte by byte here, dissected by Wireshark's `tshark`
  (with checksum validation on); the answers quote tshark's fields;
* **DNS** — BIND 9 serving invented zones in a namespace, queried with `dig`.

The benchmark's network items (`RESERVED`) are not taught here.
"""

from __future__ import annotations

import json
import random
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/network_ledger.json"

RESERVED: dict[str, str] = {
    "v1 net-0001 / v2 net-0101": "port-to-service recall (445, 3389)",
    "v2 net-0102 / v1 net-0002 / v2 net-0105": "nmap options, SYN (half-open) scans",
    "v1 net-0003 / v2 net-0107": "DNS tunnelling via TXT / high-entropy names",
    "v2 net-0103": "ARP spoofing",
    "v2 net-0104": "beaconing",
    "v2 net-0106": "segmentation against lateral movement",
}

SRV, CLI, CLI2 = "10.20.0.1", "10.20.0.2", "10.20.0.66"


@dataclass
class NetCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_network_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"network ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. firewall verdicts
# ----------------------------------------------------------------------------------

def _nft(body: str, policy: str = "accept", hook: str = "input") -> str:
    lines = "\n".join(f"    {x}" for x in body.strip().splitlines())
    return (f"table ip filter {{\n  chain {hook} {{\n    type filter hook {hook} priority 0; "
            f"policy {policy};\n{lines}\n  }}\n}}")


#: id -> rules (nft text, or a list of iptables commands), where they load, listeners,
#: probes, and the outcome the scenario is built to show
FW_PLAN: dict[str, dict[str, Any]] = {
    "drop": {"rules": _nft("tcp dport 443 counter drop"), "listen": {"srv": [443]},
             "probes": [{"to": SRV, "port": 443}], "want": ["timeout"]},
    "reject-default": {"rules": _nft("tcp dport 443 counter reject"), "listen": {"srv": [443]},
                       "probes": [{"to": SRV, "port": 443}], "want": ["ECONNREFUSED"]},
    "reject-tcp-reset": {"rules": _nft("tcp dport 443 counter reject with tcp reset"),
                         "listen": {"srv": [443]}, "probes": [{"to": SRV, "port": 443}],
                         "want": ["ECONNREFUSED"]},
    "reject-host-unreach": {"rules": _nft("tcp dport 443 reject with icmp type host-unreachable"),
                            "listen": {"srv": [443]}, "probes": [{"to": SRV, "port": 443}],
                            "want": ["EHOSTUNREACH"]},
    "reject-admin-prohib": {"rules": _nft("tcp dport 443 reject with icmp type admin-prohibited"),
                            "listen": {"srv": [443]}, "probes": [{"to": SRV, "port": 443}],
                            "want": ["EHOSTUNREACH"]},
    "closed-port": {"rules": None, "listen": {"srv": []}, "probes": [{"to": SRV, "port": 8443}],
                    "want": ["ECONNREFUSED"]},
    "first-match-drop": {"rules": _nft("tcp dport 8080 drop\ntcp dport 8080 accept"),
                         "listen": {"srv": [8080]}, "probes": [{"to": SRV, "port": 8080}],
                         "want": ["timeout"]},
    "first-match-accept": {"rules": _nft("tcp dport 8080 accept\ntcp dport 8080 drop"),
                           "listen": {"srv": [8080]}, "probes": [{"to": SRV, "port": 8080}],
                           "want": ["connected"]},
    "policy-drop": {"rules": _nft("tcp dport 22 accept", policy="drop"),
                    "listen": {"srv": [22, 443]},
                    "probes": [{"to": SRV, "port": 22}, {"to": SRV, "port": 443}],
                    "want": ["connected", "timeout"]},
    "source-cidr": {"rules": _nft("ip saddr 10.20.0.0/26 tcp dport 22 accept", policy="drop"),
                    "listen": {"srv": [22]},
                    "probes": [{"to": SRV, "port": 22, "src": CLI},
                               {"to": SRV, "port": 22, "src": CLI2}],
                    "want": ["connected", "timeout"]},
    "output-no-state": {"rules": _nft("tcp sport 22 tcp flags & (syn | ack) == syn | ack "
                                      "drop", hook="output"),
                        "listen": {"srv": [22]}, "probes": [{"to": SRV, "port": 22}],
                        "want": ["timeout"]},
    "output-policy-drop": {"rules": _nft("udp dport 53 accept", policy="drop", hook="output"),
                           "listen": {"srv": [22]}, "probes": [{"to": SRV, "port": 22}],
                           "want": ["timeout"]},
    "output-established": {"rules": _nft("ct state established,related accept\nudp dport 53 "
                                         "accept", policy="drop", hook="output"),
                           "listen": {"srv": [22]}, "probes": [{"to": SRV, "port": 22}],
                           "want": ["connected"]},
    "client-stateful": {"rules": _nft("ct state established,related accept\niif lo accept",
                                      policy="drop"), "on": "cli",
                        "listen": {"srv": [443], "cli": [8000]},
                        "probes": [{"to": SRV, "port": 443},
                                   {"from": "srv", "to": CLI, "port": 8000}],
                        "want": ["connected", "timeout"]},
    "client-no-state": {"rules": _nft("iif lo accept", policy="drop"), "on": "cli",
                        "listen": {"srv": [443]}, "probes": [{"to": SRV, "port": 443}],
                        "want": ["timeout"]},
    "udp-closed": {"rules": None, "listen": {"srv": []},
                   "probes": [{"to": SRV, "port": 5353, "proto": "udp"}],
                   "want": ["ECONNREFUSED"]},
    "udp-drop": {"rules": _nft("udp dport 5353 drop"), "listen": {"udp": [5353]},
                 "probes": [{"to": SRV, "port": 5353, "proto": "udp"}], "want": ["timeout"]},
    "udp-open": {"rules": None, "listen": {"udp": [5353]},
                 "probes": [{"to": SRV, "port": 5353, "proto": "udp"}], "want": ["reply"]},
    "udp-reject": {"rules": _nft("udp dport 5353 reject"), "listen": {"udp": [5353]},
                   "probes": [{"to": SRV, "port": 5353, "proto": "udp"}],
                   "want": ["ECONNREFUSED"]},
    "ipt-append": {"rules": ["iptables -A INPUT -p tcp --dport 8080 -j ACCEPT",
                             "iptables -A INPUT -p tcp --dport 8080 -j DROP"],
                   "listen": {"srv": [8080]}, "probes": [{"to": SRV, "port": 8080}],
                   "want": ["connected"]},
    "ipt-insert": {"rules": ["iptables -A INPUT -p tcp --dport 8080 -j ACCEPT",
                             "iptables -I INPUT -p tcp --dport 8080 -j DROP"],
                   "listen": {"srv": [8080]}, "probes": [{"to": SRV, "port": 8080}],
                   "want": ["timeout"]},
    "ipt-policy": {"rules": ["iptables -P INPUT DROP",
                             "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j "
                             "ACCEPT",
                             "iptables -A INPUT -p tcp --dport 22 -j ACCEPT"],
                   "listen": {"srv": [22, 8080]},
                   "probes": [{"to": SRV, "port": 22}, {"to": SRV, "port": 8080}],
                   "want": ["connected", "timeout"]},
    "loopback-forgotten": {"rules": _nft("ct state established,related accept\ntcp dport 22 "
                                         "accept", policy="drop"),
                           "listen": {"srv": [8080]},
                           "probes": [{"from": "srv", "to": "127.0.0.1", "port": 8080}],
                           "want": ["timeout"]},
    "ping-blocked": {"rules": _nft("icmp type echo-request drop"), "listen": {"srv": [22]},
                     "probes": [{"to": SRV, "proto": "icmp"}, {"to": SRV, "port": 22}],
                     "want": ["timeout", "connected"]},
}

TIMEOUT = 2.5


def _rules_text(p: dict[str, Any]) -> str:
    if p["rules"] is None:
        return "(no firewall rules — everything is accepted)"
    if isinstance(p["rules"], list):
        return "\n".join(p["rules"])
    return str(p["rules"])


def _probe_text(pr: dict[str, Any]) -> str:
    src = "the server itself" if pr.get("from") == "srv" else \
        f"the client ({pr.get('src', CLI)})"
    if pr.get("proto") == "icmp":
        return f"an ICMP echo (ping) from {src} to {pr['to']}"
    if pr.get("proto") == "udp":
        return f"a UDP datagram from {src} to {pr['to']}:{pr['port']} (then waits for a reply)"
    return f"a TCP connect from {src} to {pr['to']}:{pr['port']}"


def _outcome_text(r: dict[str, Any], pr: dict[str, Any]) -> str:
    o = r["outcome"]
    if o == "connected":
        return "**connects**"
    if o == "reply":
        return "**gets a reply**"
    if o == "timeout":
        return f"**times out** (nothing comes back within {TIMEOUT:g} s)"
    return f"**fails immediately with `{o}` (\"{r['detail']}\")**"


def _fw_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> WinOrNet:
    res = L["firewall"][cid]
    where = "the client" if p.get("on") == "cli" else "the server (10.20.0.1)"
    lst = ", ".join(f"TCP {x}" for x in p["listen"].get("srv", [])) + \
        ", ".join(f"UDP {x}" for x in p["listen"].get("udp", []))
    if any(r["outcome"] == "reply" and pr.get("proto") == "udp"
           for r, pr in zip(res["probes"], p["probes"], strict=True)):
        lst += " (a service that sends every datagram back)"  # what the ledger's one does
    lang = "iptables" if isinstance(p["rules"], list) else "nft"
    prompt = (f"Rules loaded on {where}:\n```\n{_rules_text(p)}\n```\n"
              f"Server listening on: {lst or 'nothing on the probed port'}"
              + (f"; the client listens on TCP {p['listen']['cli'][0]}" if "cli" in p["listen"]
                 else "") + ".\nThen: " + "; ".join(_probe_text(x) for x in p["probes"]) + ".\n"
              + _pick(rng, ["What does each attempt return, and why?",
                            "Predict exactly what the client sees.",
                            "What happens on the wire and what does the application get?"]))
    parts = [f"{i}. {_probe_text(pr)[0].upper() + _probe_text(pr)[1:]} "
             f"{_outcome_text(r, pr)}." for i, (pr, r) in enumerate(zip(p["probes"],
                                                                       res["probes"],
                                                                       strict=True), 1)]
    wire = res.get("wire") or []
    wire_txt = ("Captured on the server's interface: " + "; ".join(f"`{w}`" for w in wire)
                + "." if wire else "")
    counters = res.get("counters") or {}
    ctr = (f"The drop rule's counter reads {list(counters.values())[0]} packets for one connect "
           "attempt — the SYN and the kernel's retransmissions of it; the capture sees them "
           "arrive because it taps the interface before the firewall."
           if cid == "drop" and counters else "")
    why = FW_WHY[cid]
    a = "\n".join(parts) + f"\n\n{why}" + (f"\n\n{wire_txt}" if wire_txt else "") + \
        (f" {ctr}" if ctr else "")
    hard = cid in ("output-no-state", "output-established", "client-no-state",
                   "loopback-forgotten", "reject-host-unreach", "ipt-insert", "udp-drop")
    return NetCase(f"v3-net-fw-{cid}", "firewall", cid, prompt, a,
                   {"outcomes": [r["outcome"] for r in res["probes"]], "lang": lang},
                   "advanced" if hard else "intermediate")


WinOrNet = NetCase

FW_WHY: dict[str, str] = {
    "drop": "`drop` discards the packet silently, so the client's kernel retransmits its SYN "
            "until the application gives up. A timeout is what a silently filtered port looks "
            "like.",
    "reject-default": "`reject` answers the SYN with an ICMP port-unreachable, which the "
                      "client's TCP turns into \"connection refused\" at once — the same "
                      "error a closed port gives, although a closed TCP port answers with a RST "
                      "instead: the difference shows on the wire, not in the application.",
    "reject-tcp-reset": "`reject with tcp reset` answers with a TCP RST, exactly what the "
                        "kernel sends for a closed port; the client can't tell the two apart.",
    "reject-host-unreach": "The ICMP host-unreachable makes the client report \"No route to "
                           "host\" even though the host is up and answering — the error names "
                           "the ICMP the firewall chose, not the real state of the network.",
    "reject-admin-prohib": "ICMP admin-prohibited (type 3, code 13) is the honest \"a filter "
                           "said no\" message, but Linux maps it to the same EHOSTUNREACH, "
                           "\"No route to host\". Check firewalls before routing when you see "
                           "it.",
    "closed-port": "Nothing listens on 8443, so the server's kernel answers the SYN with a "
                   "RST; the client reports \"connection refused\". No firewall is involved.",
    "first-match-drop": "A chain is evaluated top to bottom and `drop` is a final verdict: the "
                        "first matching rule wins, so the later `accept` is never reached.",
    "first-match-accept": "`accept` is a final verdict for this chain, so the `drop` below it "
                          "never sees the packet — rule order is the policy.",
    "policy-drop": "Port 22 matches the `accept`; port 443 matches nothing and falls to the "
                   "chain's `policy drop`, so it is silently discarded.",
    "source-cidr": "`10.20.0.0/26` covers 10.20.0.0–10.20.0.63: the connection from 10.20.0.2 "
                   "matches, the one from 10.20.0.66 doesn't and hits the drop policy.",
    "output-no-state": "The inbound SYN is accepted, but the server's own SYN-ACK is dropped "
                       "in the output chain, so the handshake never completes. Return traffic "
                       "needs a rule too.",
    "output-policy-drop": "With an output policy of drop and no rule for replies, the server "
                          "receives the SYN but can't answer it; the client sees only "
                          "silence.",
    "output-established": "`ct state established,related accept` lets the replies of "
                          "connections conntrack already knows about leave, so the SYN-ACK "
                          "goes out and the connection works.",
    "client-stateful": "The client's input chain accepts only packets belonging to "
                       "connections it already tracks: replies to its own outbound "
                       "connection get in, a new inbound connection to its listener doesn't.",
    "client-no-state": "Without `ct state established,related accept`, the client's own input "
                       "chain drops the SYN-ACK of the connection it started — a default-drop "
                       "input policy breaks outbound traffic too.",
    "udp-closed": "Nothing listens on UDP 5353, so the server's kernel sends ICMP "
                  "port-unreachable; a connected UDP socket reports that on the next `recv` "
                  "as \"connection refused\".",
    "udp-drop": "The firewall discards the datagram, so nothing comes back — exactly what an "
                "open UDP service that ignores the request looks like. With UDP, silence "
                "proves nothing.",
    "udp-open": "This service sends the datagram back, so a reply arrives, and a reply is the "
                "only positive proof that a UDP service is reachable. It depends on the "
                "service: one that ignored the request would leave the client with a timeout, "
                "exactly like a firewall that drops.",
    "udp-reject": "`reject` on UDP sends ICMP port-unreachable, so the filtered port looks "
                  "exactly like a closed one.",
    "ipt-append": "`-A` appends: the DROP lands *after* the ACCEPT, and the first match "
                  "wins, so the new rule never fires.",
    "ipt-insert": "`-I` inserts at the top of the chain, so the DROP is evaluated before the "
                  "ACCEPT and wins.",
    "ipt-policy": "Port 22 is accepted explicitly; 8080 matches nothing and falls to the "
                  "chain policy DROP. The conntrack rule keeps replies to the host's own "
                  "connections working.",
    "loopback-forgotten": "Traffic to 127.0.0.1 also passes the input chain (interface `lo`). "
                          "With a drop policy and no `iif lo accept`, the host can't reach its "
                          "own local services.",
    "ping-blocked": "The echo request is dropped but TCP 22 is accepted: a failed ping says "
                    "nothing about whether the host is up or which ports are reachable.",
}


# ----------------------------------------------------------------------------------
# 2. packet decoding (packets built here, decoded by tshark)
# ----------------------------------------------------------------------------------

def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = int(sum(struct.unpack(f"!{len(data) // 2}H", data)))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip4(src: str, dst: str, proto: int, payload: bytes, *, ttl: int = 64, ident: int = 0x1C46,
         df: bool = True, mf: bool = False, frag: int = 0, bad_sum: bool = False,
         total: int | None = None) -> bytes:
    flags = (0x4000 if df else 0) | (0x2000 if mf else 0) | frag
    length = total if total is not None else 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, length, ident, flags, ttl, proto, 0,
                      bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    c = _csum(hdr)
    if bad_sum:
        c ^= 0x00F0
    return hdr[:10] + struct.pack("!H", c) + hdr[12:] + payload


def _pseudo4(src: str, dst: str, proto: int, length: int) -> bytes:
    return struct.pack("!4s4sBBH", bytes(map(int, src.split("."))),
                       bytes(map(int, dst.split("."))), 0, proto, length)


def _tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, win: int,
         opts: bytes = b"", data: bytes = b"", v6: bool = False) -> bytes:
    off = (20 + len(opts)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off << 4, flags, win, 0, 0) + opts
    seg = hdr + data
    pseudo = _pseudo6(src, dst, 6, len(seg)) if v6 else _pseudo4(src, dst, 6, len(seg))
    c = _csum(pseudo + seg)
    return seg[:16] + struct.pack("!H", c) + seg[18:]


def _udp(src: str, dst: str, sport: int, dport: int, data: bytes) -> bytes:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    c = _csum(_pseudo4(src, dst, 17, len(seg)) + seg) or 0xFFFF
    return seg[:6] + struct.pack("!H", c) + seg[8:]


def _icmp(typ: int, code: int, body: bytes) -> bytes:
    msg = struct.pack("!BBHI", typ, code, 0, 0) + body
    return msg[:2] + struct.pack("!H", _csum(msg)) + msg[4:]


def _ip6bytes(a: str) -> bytes:
    import ipaddress
    return ipaddress.IPv6Address(a).packed


def _pseudo6(src: str, dst: str, nh: int, length: int) -> bytes:
    return _ip6bytes(src) + _ip6bytes(dst) + struct.pack("!I3xB", length, nh)


SYN_OPTS = bytes([2, 4, 0x05, 0xB4, 4, 2, 1, 3, 3, 7, 1, 1])  # MSS 1460, SACK_PERM, NOP, WS 7
F = {"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08, "ACK": 0x10, "URG": 0x20,
     "ECE": 0x40, "CWR": 0x80}


def _dns_query(qid: int, name: str, qtype: int) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def packets() -> dict[str, list[bytes]]:
    """id -> raw IP packets (the capture to decode)."""
    c, s = CLI, SRV
    seq, sseq = 0x8F3A21C0, 0x2D7E0B11
    syn = _ip4(c, s, 6, _tcp(c, s, 50514, 443, seq, 0, F["SYN"], 64240, SYN_OPTS))
    orig_udp = _ip4(c, s, 17, _udp(c, s, 41020, 5353, b"probe"), ident=0x51A2)
    orig_syn = _ip4(c, s, 6, _tcp(c, s, 50530, 9000, seq + 7, 0, F["SYN"], 64240, SYN_OPTS),
                    ident=0x6B10)
    trace = _ip4(c, "198.51.100.7", 17, _udp(c, "198.51.100.7", 40001, 33434, b"\0" * 24),
                 ttl=1, ident=0x7C01, df=False)
    big = _udp(c, s, 40500, 9999, bytes(range(256)) * 8)  # 2056-byte UDP datagram
    f1 = _ip4(c, s, 17, big[:1480], ident=0x3344, df=False, mf=True, frag=0,
              total=1500)
    f2 = _ip4(c, s, 17, big[1480:], ident=0x3344, df=False, mf=False, frag=1480 // 8)
    v6c, v6s = "fd00:20::2", "fd00:20::1"
    tcp6 = _tcp(v6c, v6s, 50600, 22, seq, 0, F["SYN"], 64800, SYN_OPTS, v6=True)
    ip6 = struct.pack("!IHBB", 0x60000000, len(tcp6), 6, 64) + _ip6bytes(v6c) + \
        _ip6bytes(v6s) + tcp6
    data = b"GET /health HTTP/1.1\r\nHost: api\r\n\r\n"
    return {
        "syn": [syn],
        "synack": [_ip4(s, c, 6, _tcp(s, c, 443, 50514, sseq, seq + 1, F["SYN"] | F["ACK"], 65160,
                                       SYN_OPTS), ident=0)],
        "rstack": [_ip4(s, c, 6, _tcp(s, c, 8443, 50522, 0, seq + 1, F["RST"] | F["ACK"], 0),
                        ident=0)],
        "finack": [_ip4(c, s, 6, _tcp(c, s, 50514, 443, seq + 1 + 512, sseq + 1 + 2048,
                                      F["FIN"] | F["ACK"], 501), ident=0x1C52)],
        "pshack": [_ip4(c, s, 6, _tcp(c, s, 50514, 8080, seq + 1, sseq + 1, F["PSH"] | F["ACK"],
                                      502, b"", data), ident=0x1C47)],
        "icmp-port": [_ip4(s, c, 1, _icmp(3, 3, orig_udp[:28]), ident=0x0A0B, df=False)],
        "icmp-admin": [_ip4(s, c, 1, _icmp(3, 13, orig_syn[:28]), ident=0x0A0C, df=False)],
        "ttl-exceeded": [_ip4("10.20.9.1", c, 1, _icmp(11, 0, trace[:28]), ident=0x0D0E,
                              df=False)],
        "fragments": [f1, f2],
        "bad-checksum": [_ip4(c, s, 6, _tcp(c, s, 50514, 443, seq, 0, F["SYN"], 64240,
                                            SYN_OPTS), bad_sum=True)],
        "ipv6-syn": [ip6],
        "dns-query": [_ip4(c, s, 17, _udp(c, s, 53114, 53,
                                          _dns_query(0x3A7C, "printer.corp.example", 28)),
                           ident=0x2F01)],
        "ecn-syn": [_ip4(c, s, 6, _tcp(c, s, 50540, 443, seq + 99, 0,
                                       F["SYN"] | F["ECE"] | F["CWR"], 64240, SYN_OPTS))],
    }


TSHARK_FIELDS = ["ip.version", "ip.hdr_len", "ip.len", "ip.id", "ip.flags.df", "ip.flags.mf",
                 "ip.frag_offset", "ip.ttl", "ip.proto", "ip.checksum.status", "ip.src", "ip.dst",
                 "ipv6.plen", "ipv6.nxt", "ipv6.hlim", "ipv6.src", "ipv6.dst",
                 "tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.ack_raw", "tcp.hdr_len",
                 "tcp.flags", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.flags.fin",
                 "tcp.flags.push", "tcp.flags.ece", "tcp.flags.cwr", "tcp.window_size_value",
                 "tcp.options.mss_val", "tcp.options.wscale.shift", "tcp.options.sack_perm",
                 "tcp.len", "tcp.checksum.status", "udp.srcport", "udp.dstport", "udp.length",
                 "udp.checksum.status", "icmp.type", "icmp.code", "icmp.checksum.status",
                 "dns.id", "dns.flags.recdesired", "dns.qry.name", "dns.qry.type",
                 "ip.reassembled_in", "_ws.col.Protocol", "_ws.col.Info", "_ws.expert"]


def hexdump(b: bytes, limit: int = 96) -> str:
    # Every packet whose answer decodes past its headers is shown whole (all are <= 96
    # bytes); only the two large fragments are cut, and their answers use header fields only.
    shown = b if len(b) <= limit else b[:48]
    out = "\n".join(f"{i:04x}  " + " ".join(f"{x:02x}" for x in shown[i:i + 16])
                    for i in range(0, len(shown), 16))
    return out + (f"\n...   ({len(b)} bytes in total)" if len(shown) < len(b) else "")


def _f(pk: dict[str, str], k: str) -> str:
    return pk.get(k, "")


def _first(v: str) -> str:
    return v.split(",")[0] if v else v


def _flags_text(pk: dict[str, str]) -> str:
    names = [n for n, k in (("SYN", "tcp.flags.syn"), ("FIN", "tcp.flags.fin"),
                            ("RST", "tcp.flags.reset"), ("PSH", "tcp.flags.push"),
                            ("ECE", "tcp.flags.ece"), ("CWR", "tcp.flags.cwr"),
                            ("ACK", "tcp.flags.ack")) if _first(_f(pk, k)) in ("1", "True")]
    return "/".join(names)


PROTO = {"1": "ICMP", "6": "TCP", "17": "UDP"}

ICMP_NAMES = {("3", "3"): "Destination unreachable — port unreachable",
              ("3", "13"): "Destination unreachable — communication administratively "
                           "prohibited",
              ("11", "0"): "Time exceeded — TTL exceeded in transit"}


def _pkt_case(cid: str, L: dict[str, Any], rng: random.Random) -> NetCase:
    raw = [bytes.fromhex(h) for h in L["packets"][cid]["hex"]]
    dec = L["packets"][cid]["tshark"]
    pk = dec[0]
    dump = "\n\n".join((f"Packet {i}:\n" if len(raw) > 1 else "") + hexdump(b)
                       for i, b in enumerate(raw, 1))
    prompt = (("Two IP packets from a capture (raw IP, no link-layer header):" if len(raw) > 1
               else "An IP packet from a capture (raw IP, no link-layer header):")
              + f"\n```\n{dump}\n```\n"
              + _pick(rng, ["Decode the headers. What is this packet and what does it tell "
                            "you?", "Walk through the header fields that matter here.",
                            "What would Wireshark show, and how do you read it?"]))
    lines: list[str] = []
    if _f(pk, "ip.version") == "4" or _f(pk, "ip.src"):
        df = _first(_f(pk, "ip.flags.df")) in ("1", "True")
        mf = _first(_f(pk, "ip.flags.mf")) in ("1", "True")
        lines.append(f"**IPv4** {_first(_f(pk, 'ip.src'))} → {_first(_f(pk, 'ip.dst'))}: header "
                     f"{_first(_f(pk, 'ip.hdr_len'))} bytes (IHL 5), total length "
                     f"{_first(_f(pk, 'ip.len'))}, TTL {_first(_f(pk, 'ip.ttl'))}, protocol "
                     f"{_first(_f(pk, 'ip.proto'))} "
                     f"({PROTO.get(_first(_f(pk, 'ip.proto')), '?')})"
                     + (", Don't Fragment set" if df else "") + (", More Fragments set" if mf
                                                                 else "") + ".")
    if _f(pk, "ipv6.src"):
        lines.append(f"**IPv6** {_f(pk, 'ipv6.src')} → {_f(pk, 'ipv6.dst')}: payload length "
                     f"{_f(pk, 'ipv6.plen')}, next header {_f(pk, 'ipv6.nxt')} (TCP), hop limit "
                     f"{_f(pk, 'ipv6.hlim')}.")
    if _f(pk, "tcp.srcport") and not _f(pk, "icmp.type"):  # an ICMP quote has no full TCP header
        opts = []
        if _f(pk, "tcp.options.mss_val"):
            opts.append(f"MSS {_f(pk, 'tcp.options.mss_val')}")
        if _f(pk, "tcp.options.sack_perm"):
            opts.append("SACK permitted")
        if _f(pk, "tcp.options.wscale.shift"):
            opts.append(f"window scale {_f(pk, 'tcp.options.wscale.shift')}")
        lines.append(f"**TCP** {_f(pk, 'tcp.srcport')} → {_f(pk, 'tcp.dstport')}, flags "
                     f"**{_flags_text(pk)}** (`{_f(pk, 'tcp.flags')}`), seq "
                     f"{_f(pk, 'tcp.seq_raw')}, ack {_f(pk, 'tcp.ack_raw')}, header "
                     f"{_f(pk, 'tcp.hdr_len')} bytes, window {_f(pk, 'tcp.window_size_value')}, "
                     f"payload {_f(pk, 'tcp.len')} bytes"
                     + (f"; options: {', '.join(opts)}" if opts else "") + ".")
    if _f(pk, "icmp.type"):
        t, cde = _first(_f(pk, "icmp.type")), _first(_f(pk, "icmp.code"))
        inner_dst = _f(pk, "ip.dst").split(",")[-1]
        inner_port = (_f(pk, "udp.dstport") or _f(pk, "tcp.dstport")).split(",")[-1]
        proto = "UDP" if _f(pk, "udp.dstport") else "TCP"
        lines.append(f"**ICMP type {t}, code {cde}** — {ICMP_NAMES[(t, cde)]}. Its payload is "
                     f"the start of the packet that triggered it: {proto} to {inner_dst}:"
                     f"{inner_port}.")
    if _f(pk, "udp.srcport") and not _f(pk, "icmp.type"):
        lines.append(f"**UDP** {_f(pk, 'udp.srcport')} → {_f(pk, 'udp.dstport')}, length "
                     f"{_f(pk, 'udp.length')}.")
    if _f(pk, "dns.qry.name"):
        lines.append(f"**DNS query** id 0x{int(_f(pk, 'dns.id'), 0):04x}, recursion desired, "
                     f"for `{_f(pk, 'dns.qry.name')}` type {_f(pk, 'dns.qry.type')} (AAAA).")
    a = "\n".join(f"- {x}" for x in lines) + "\n\n" + PKT_WHY[cid](dec)
    return NetCase(f"v3-net-pkt-{cid}", "packet", cid, prompt, a, {"tshark": dec},
                   "advanced" if cid in ("fragments", "icmp-admin", "ttl-exceeded",
                                         "bad-checksum", "ecn-syn") else "intermediate")


def _frag_why(dec: list[dict[str, str]]) -> str:
    o1, o2 = _first(dec[0].get("ip.frag_offset", "")), _first(dec[1].get("ip.frag_offset", ""))
    reasm = _first(dec[0].get("ip.reassembled_in", ""))
    return (f"Both packets share IP ID {_first(dec[0].get('ip.id', ''))}: they are fragments of "
            f"one datagram. The first has More Fragments set and offset {o1}; the second has "
            f"offset {o2} — counted in 8-byte units, so byte {int(o2 or 0) * 8} — and MF clear, "
            "so it is the last. Only the first fragment carries the UDP header: the ports are "
            "visible there alone, which is why anything that filters on ports must reassemble "
            "first" + (f" (tshark reassembles the datagram in packet {reasm})" if reasm else "")
            + ".")


PKT_WHY: dict[str, Any] = {
    "syn": lambda d: "Only SYN is set and the ack field is 0: the first packet of a new TCP "
                     "connection. The options advertise what the client supports.",
    "synack": lambda d: "SYN/ACK whose ack is the client's sequence number + 1: the server "
                        "accepted the connection and is replying with its own options.",
    "rstack": lambda d: "RST/ACK with seq 0 and window 0, acknowledging the client's SYN: a "
                        "kernel refusing a connection to a port nothing listens on (or a "
                        "firewall that rejects with a reset — they look the same).",
    "finack": lambda d: "FIN/ACK: this side has finished sending and starts closing the "
                        "connection.",
    "pshack": lambda d: "PSH/ACK carrying application data: payload = IP total length − IP "
                        "header − TCP header. The bytes are an HTTP request in cleartext.",
    "icmp-port": lambda d: "The target host has nothing listening on that UDP port — or a "
                           "firewall rejected the datagram with this message.",
    "icmp-admin": lambda d: "A filter refused this TCP packet to port 9000 and said so. The "
                            "quote holds only the first 8 bytes of its TCP header — the "
                            "ports and sequence number — so its flags aren't visible. Linux "
                            "applications report this as \"No route to host\".",
    "ttl-exceeded": lambda d: "A router (10.20.9.1) dropped the packet because its TTL "
                              "reached zero. The embedded datagram has TTL 1 and destination "
                              "port 33434 — the classic traceroute probe, one hop.",
    "fragments": _frag_why,
    "bad-checksum": lambda d: "tshark flags the IPv4 header checksum as **bad** "
                              f"(status {d[0].get('ip.checksum.status')}"
                              + (", " + d[0]["_ws.expert"].split(": ", 1)[1].split(",")[0]
                                 .replace("Bad checksum [", "").rstrip("]")
                                 if "Bad checksum" in d[0].get("_ws.expert", "") else "")
                              + "): a receiving host "
                              "discards such a packet before TCP ever sees it. (Captures "
                              "taken on the sending host often show bad checksums because of "
                              "TCP/IP checksum offload — the NIC fills them in later; on the wire or at a "
                              "receiver it is real.)",
    "ipv6-syn": lambda d: "An IPv6 TCP SYN: no IHL or header checksum in IPv6 — the fixed 40-"
                          "byte header is followed by the TCP segment.",
    "dns-query": lambda d: "A standard query over UDP 53 asking for the IPv6 address of a host.",
    "ecn-syn": lambda d: "SYN with ECE and CWR both set: the client is asking to use Explicit "
                         "Congestion Notification on this connection, nothing more.",
}


# ----------------------------------------------------------------------------------
# 3. DNS (BIND 9 + dig)
# ----------------------------------------------------------------------------------

ZONE = """$TTL 3600
@            IN SOA  ns1.corp.example. hostmaster.corp.example. ( 2026122801 7200 900 1209600 300 )
@            IN NS   ns1.corp.example.
@            IN MX   10 mail.corp.example.
@            IN MX   20 mail-backup.corp.example.
ns1          IN A    10.20.0.1
web          IN A    10.20.0.30
www          IN CNAME web
portal       IN CNAME portal.vendor-cloud.example.
printer      IN A    10.20.0.40
mail         IN A    10.20.0.25
mail-backup  IN A    10.20.0.26
dc1          IN A    10.20.0.10
_ldap._tcp   IN SRV  0 100 389 dc1.corp.example.
*.dev        IN A    10.20.0.50
build.dev    IN MX   10 mail.corp.example.
""" + "".join(f"pool         IN A    10.20.0.{i}\n" for i in range(101, 141))

REVERSE = """$TTL 3600
@   IN SOA ns1.corp.example. hostmaster.corp.example. ( 2026122801 7200 900 1209600 300 )
@   IN NS  ns1.corp.example.
25  IN PTR mail.corp.example.
30  IN PTR web.corp.example.
"""

#: id -> (dig arguments, client source address, what to ask)
DNS_PLAN: dict[str, tuple[list[str], str, str]] = {
    "nxdomain": (["intranet.corp.example", "A"], CLI,
                 "What does the status mean, and how long may a resolver cache the answer?"),
    "nodata": (["printer.corp.example", "AAAA"], CLI,
               "The name exists — so why no answer? Is this the same as NXDOMAIN?"),
    "cname-chain": (["www.corp.example", "A"], CLI, "How was the address reached?"),
    "cname-dangling": (["portal.corp.example", "A"], CLI,
                       "Where does this name actually point, and what should you check?"),
    "wildcard": (["ci-runner-17.dev.corp.example", "A"], CLI,
                 "No record was created for this name. Where does the answer come from?"),
    "wildcard-existing": (["build.dev.corp.example", "A"], CLI,
                          "There is a `*.dev` wildcard with an A record. Why doesn't it "
                          "answer this query?"),
    "axfr-allowed": (["corp.example", "AXFR"], CLI,
                     "What did the client get, and why does it matter who can do this?"),
    "axfr-refused": (["corp.example", "AXFR"], CLI2,
                     "Why did this transfer fail when the same query works from 10.20.0.2?"),
    "ptr": (["-x", "10.20.0.25"], CLI, "Which name is queried, and what does the answer say?"),
    "srv": (["_ldap._tcp.corp.example", "SRV"], CLI, "Decode the answer."),
    "mx": (["corp.example", "MX"], CLI, "Which server receives mail first?"),
    "truncated": (["pool.corp.example", "A", "+bufsize=512", "+ignore"], CLI,
                  "What does the `tc` flag mean, and what should a client do?"),
    "refused-recursion": (["www.example.org", "A"], CLI,
                          "Why REFUSED, and is the server misconfigured?"),
}


def _dns_case(cid: str, spec: tuple[list[str], str, str], L: dict[str, Any],
              rng: random.Random) -> NetCase:
    args, src, ask = spec
    r = L["dns"][cid]
    cmd = "dig @10.20.0.1 " + " ".join(args) + (f" -b {src}" if src != CLI else "")
    shown = "\n".join(r["display"])
    prompt = (f"From {src}, against the authoritative server for `corp.example` (BIND, "
              f"recursion disabled):\n```\n$ {cmd}\n{shown}\n```\n{ask}")
    a = DNS_WHY[cid](r)
    return NetCase(f"v3-net-dns-{cid}", "dns", cid, prompt, a,
                   {"status": r.get("status"), "flags": r.get("flags"),
                    "answer": r.get("answer"), "authority": r.get("authority")},
                   "advanced" if cid in ("wildcard-existing", "truncated", "nodata",
                                         "cname-dangling") else "intermediate")


def _soa_ttl(r: dict[str, Any]) -> str:
    soa = [x for x in r["authority"] if " SOA " in f" {x} "]
    return soa[0].split()[1] if soa else "?"


DNS_WHY: dict[str, Any] = {
    "nxdomain": lambda r: (f"**NXDOMAIN — the name does not exist at all** (flags "
                           f"`{r['flags']}`: an authoritative answer). The authority section "
                           f"carries the zone's SOA with TTL {_soa_ttl(r)}: the SOA's last "
                           "field (300) is the negative-caching TTL, and the record is served "
                           "with the smaller of that and the SOA's own TTL, so resolvers may "
                           f"cache \"no such name\" for {_soa_ttl(r)} seconds."),
    "nodata": lambda r: ("**NOERROR with an empty answer (\"NODATA\") — not NXDOMAIN.** "
                         "`printer.corp.example` exists, but has no AAAA record; the SOA in "
                         f"the authority section (TTL {_soa_ttl(r)}) sets how long that "
                         "absence may be cached. NXDOMAIN would mean no record of any type "
                         "exists for the name."),
    "cname-chain": lambda r: ("**Through an alias:** " + " → ".join(
        f"`{x.split()[0]}` {x.split()[3]} `{x.split()[4]}`" for x in r["answer"])
        + ". The server follows the CNAME inside its own zone and returns the whole chain; "
          "the address belongs to `web`, `www` is only a pointer."),
    "cname-dangling": lambda r: ("**Only half an answer:** `portal.corp.example` is a CNAME to "
                                 f"`{r['answer'][0].split()[4]}`, a name in a zone this server "
                                 "doesn't serve — so no address comes back (status "
                                 f"{r['status']}). A resolver would chase the target; check "
                                 "that the target still exists and is still yours, because "
                                 "whoever controls that name controls what `portal` resolves "
                                 "to."),
    "wildcard": lambda r: (f"**From the wildcard `*.dev.corp.example`:** the answer "
                           f"`{r['answer'][0]}` is synthesized for any name under `dev` that "
                           "doesn't exist itself. Wildcards make every typo resolve — and "
                           "make inventories from DNS unreliable."),
    "wildcard-existing": lambda r: (f"**NODATA (status {r['status']}, no answer):** "
                                    "the NOERROR with no answer itself says "
                                    "`build.dev.corp.example` exists (with records of some "
                                    "other type), and a wildcard only applies to names that "
                                    "don't exist. "
                                    "So the A query gets no answer even though `*.dev` has an "
                                    "A record."),
    "axfr-allowed": lambda r: (f"**The whole zone — {r['axfr_records']} records**, from the "
                               "SOA to every host, SRV and MX (the transfer starts and ends "
                               "with the SOA). The server lets this client do it; in BIND, "
                               "`allow-transfer` controls who may. A "
                               "zone transfer hands out a complete map of names and "
                               "addresses, so only secondary servers should be allowed."),
    "axfr-refused": lambda r: ("**BIND's transfer ACL (`allow-transfer`) evidently admits "
                               "10.20.0.2 but not 10.20.0.66.** From 10.20.0.66 "
                               "BIND refuses the transfer and dig prints `"
                               + (r.get("error") or "Transfer failed.") + "`. Same query, "
                               "different source address — exactly how transfer ACLs should "
                               "behave."),
    "ptr": lambda r: (f"**dig -x builds the reverse name `{r['answer'][0].split()[0]}`** — "
                      "the octets reversed under `in-addr.arpa` — and the PTR record maps it "
                      f"to `{r['answer'][0].split()[4]}`. PTR records are set by whoever "
                      "runs the reverse zone; they are not proof of the forward name."),
    "srv": lambda r: ("**" + "; ".join(
        f"priority {x.split()[4]}, weight {x.split()[5]}, port {x.split()[6]}, target "
        f"`{x.split()[7]}`" for x in r["answer"]) + "** — clients looking for the LDAP service "
        "in `corp.example` connect to that host and port; lower priority is tried first, "
        "weight splits load among equal priorities."),
    "mx": lambda r: ("**" + " then ".join(
        f"`{x.split()[5]}` (preference {x.split()[4]})" for x in
        sorted(r["answer"], key=lambda x: int(x.split()[4]))) + "** — the lowest preference "
        "number is tried first; the other is the fallback."),
    "truncated": lambda r: (f"**`tc` = truncated** (flags `{r['flags']}`): the full "
                            "answer doesn't fit in the 512-byte UDP response this query "
                            "allowed, so the server sent a partial reply and set TC. A client "
                            "must retry over TCP — dig does that by default (`+ignore` stopped "
                            "it here). DNS over TCP port 53 is therefore normal, not "
                            "suspicious."),
    "refused-recursion": lambda r: (f"**REFUSED, and that is correct** (flags `{r['flags']}`, "
                                    "no `ra`): this server is authoritative-only. It answers "
                                    "for its own zones and won't resolve names elsewhere on "
                                    "behalf of clients" + (" — dig even warns: `"
                                                           + r["warning"] + "`"
                                                           if r.get("warning") else "")
                                    + ". An authoritative server that recursed for anyone "
                                    "would be an open resolver."),
}


# ----------------------------------------------------------------------------------

def generate(ledger: dict[str, Any]) -> list[NetCase]:
    cases: list[NetCase] = []
    for cid, p in FW_PLAN.items():
        cases.append(_fw_case(cid, p, ledger, random.Random(f"net-fw-{cid}")))
    for cid in packets():
        cases.append(_pkt_case(cid, ledger, random.Random(f"net-pkt-{cid}")))
    for cid, spec in DNS_PLAN.items():
        cases.append(_dns_case(cid, spec, ledger, random.Random(f"net-dns-{cid}")))
    return cases
