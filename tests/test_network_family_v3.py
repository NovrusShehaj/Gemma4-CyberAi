"""The sft_v0.3 network family: kernel, tshark and BIND behaviour predicted independently.

The tests carry a small model of netfilter + TCP/UDP socket behaviour, a struct-level packet
parser and a model of authoritative DNS lookup (CNAME, wildcards, NODATA, transfer ACLs,
truncation), and require each prediction to agree with both the answer and what the real
kernel, tshark and BIND did (the ledger).
"""

from __future__ import annotations

import ipaddress
import re
import struct

import pytest

from gemma_cyber.data import network_scenarios as ns
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ns.load_network_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ns.NetCase]:
    return ns.generate(ledger)


def _case(cases: list[ns.NetCase], cid: str) -> ns.NetCase:
    return next(c for c in cases if c.id == cid)


# -- firewall model --------------------------------------------------------------------

def _chain(p: dict) -> tuple[str, str, list[str]]:
    """(hook, policy, rules) from nft text, or from iptables commands."""
    if p["rules"] is None:
        return "input", "accept", []
    if isinstance(p["rules"], list):
        rules: list[str] = []
        policy = "accept"
        for c in p["rules"]:
            if c.startswith("iptables -P INPUT"):
                policy = c.split()[-1].lower()
                continue
            r = c.split("INPUT ", 1)[1]
            if "conntrack" in r:
                r = "ct state established,related accept"
            else:
                m = re.match(r"-p (\w+) --dport (\d+) -j (\w+)", r)
                assert m, c
                r = f"{m.group(1)} dport {m.group(2)} {m.group(3).lower()}"
            rules = [r] + rules if c.startswith("iptables -I") else rules + [r]
        return "input", policy, rules
    text = str(p["rules"])
    hook = re.search(r"hook (\w+)", text).group(1)  # type: ignore[union-attr]
    policy = re.search(r"policy (\w+);", text).group(1)  # type: ignore[union-attr]
    body = text.split("policy", 1)[1].split("\n")[1:]
    return hook, policy, [ln.strip() for ln in body if ln.strip() and ln.strip() != "}"]


def _verdict(rules: list[str], policy: str, pkt: dict) -> str:
    for r in rules:
        conds, verdict = r, ""
        for v in ("reject with tcp reset", "reject with icmp type host-unreachable",
                  "reject with icmp type admin-prohibited", "reject", "drop", "accept"):
            if r.endswith(v):
                conds, verdict = r[: -len(v)].replace("counter", "").strip(), v
                break
        ok = True
        for m in re.finditer(r"(tcp|udp) dport (\d+)", conds):
            ok &= pkt["proto"] == m.group(1) and pkt.get("dport") == int(m.group(2))
        for m in re.finditer(r"tcp sport (\d+)", conds):
            ok &= pkt["proto"] == "tcp" and pkt.get("sport") == int(m.group(1))
        if "flags & (syn | ack) == syn | ack" in conds:
            ok &= pkt.get("flags") == "synack"
        for m in re.finditer(r"ip saddr (\S+)", conds):
            ok &= ipaddress.ip_address(pkt["src"]) in ipaddress.ip_network(m.group(1))
        if "ct state established,related" in conds:
            ok &= pkt.get("ct") == "established"
        if conds.startswith("iif lo"):
            ok &= pkt.get("iface") == "lo"
        if "icmp type echo-request" in conds:
            ok &= pkt["proto"] == "icmp"
        if ok:
            return verdict
    return policy


ERR = {"reject": "ECONNREFUSED", "reject with tcp reset": "ECONNREFUSED",
       "reject with icmp type host-unreachable": "EHOSTUNREACH",
       "reject with icmp type admin-prohibited": "EHOSTUNREACH"}


def _predict(p: dict, probe: dict) -> str:
    hook, policy, rules = _chain(p)
    on = p.get("on", "srv")
    srv_in = (rules, policy) if on == "srv" and hook == "input" else ([], "accept")
    srv_out = (rules, policy) if on == "srv" and hook == "output" else ([], "accept")
    cli_in = (rules, policy) if on == "cli" else ([], "accept")
    proto = probe.get("proto", "tcp")
    src = probe.get("src", ns.CLI)
    if probe.get("from") == "srv":  # server → client listener or its own loopback
        target_in = srv_in if probe["to"] == "127.0.0.1" else cli_in
        iface = "lo" if probe["to"] == "127.0.0.1" else "vc"
        v = _verdict(*target_in, {"proto": "tcp", "dport": probe["port"], "src": ns.SRV,
                                  "ct": "new", "iface": iface})
        return "connected" if v == "accept" else "timeout"
    pkt = {"proto": proto, "dport": probe.get("port"), "src": src, "ct": "new", "iface": "vs"}
    v = _verdict(*srv_in, pkt)
    if v == "drop":
        return "timeout"
    if v.startswith("reject"):
        return ERR[v]
    if proto == "icmp":
        return "reply"
    listening = probe["port"] in p["listen"].get("srv" if proto == "tcp" else "udp", [])
    if not listening:
        return "ECONNREFUSED"
    if proto == "udp":
        return "reply"
    reply = {"proto": "tcp", "sport": probe["port"], "flags": "synack", "src": ns.SRV,
             "ct": "established", "iface": "vs"}
    if _verdict(*srv_out, reply) != "accept" or _verdict(*cli_in, reply) != "accept":
        return "timeout"
    return "connected"


def test_firewall(cases: list[ns.NetCase], ledger: dict) -> None:
    for cid, p in ns.FW_PLAN.items():
        got = [x["outcome"] for x in ledger["firewall"][cid]["probes"]]
        want = [_predict(p, pr) for pr in p["probes"]]
        assert want == got, (cid, want, got)
        c = _case(cases, f"v3-net-fw-{cid}")
        for i, o in enumerate(want, 1):
            line = next(ln for ln in c.answer.splitlines() if ln.startswith(f"{i}. "))
            phrase = {"connected": "**connects**", "reply": "**gets a reply**",
                      "timeout": "**times out**"}.get(o, f"`{o}`")
            assert phrase in line, (cid, i, line)
    [packets] = ledger["firewall"]["drop"]["counters"].values()
    assert int(packets) > 1  # the SYN and at least one retransmission
    assert "goes up by more than one packet per connect attempt" in \
        _case(cases, "v3-net-fw-drop").answer


# -- packets ---------------------------------------------------------------------------

def _parse(b: bytes) -> dict:
    out: dict = {}
    if b[0] >> 4 == 6:
        out.update(v=6, nh=b[6], hlim=b[7], plen=struct.unpack("!H", b[4:6])[0])
        l4, proto = b[40:], b[6]
    else:
        ihl = (b[0] & 0xF) * 4
        tot, ident, ff = struct.unpack("!HHH", b[2:8])
        out.update(v=4, ihl=ihl, len=tot, id=ident, df=bool(ff & 0x4000), mf=bool(ff & 0x2000),
                   off=ff & 0x1FFF, ttl=b[8], proto=b[9])
        l4, proto = b[ihl:], b[9]
    if proto in (6, 17) and len(l4) < 16:  # the 8 bytes an ICMP error quotes
        sp, dp = struct.unpack("!HH", l4[:4])
        out.update(sport=sp, dport=dp)
    elif proto == 6:
        sp, dp, seq, ack, offf, fl, win = struct.unpack("!HHIIBBH", l4[:16])
        out.update(sport=sp, dport=dp, seq=seq, ack=ack, thl=(offf >> 4) * 4, flags=fl, win=win)
    elif proto == 1:
        out.update(icmp=(l4[0], l4[1]), inner=_parse(l4[8:]))
    elif proto == 17 and not out.get("off"):
        sp, dp, ln = struct.unpack("!HHH", l4[:6])
        out.update(sport=sp, dport=dp, ulen=ln)
    return out


def test_packets(cases: list[ns.NetCase], ledger: dict) -> None:
    built = ns.packets()
    for cid, pkts in built.items():
        led = ledger["packets"][cid]
        assert [bytes.fromhex(h) for h in led["hex"]] == pkts, cid  # ledger matches the builder
        c = _case(cases, f"v3-net-pkt-{cid}")
        p, t = _parse(pkts[0]), led["tshark"][0]
        if p["v"] == 4:
            assert str(p["ttl"]) == t["ip.ttl"].split(",")[0], cid
            assert f"TTL {p['ttl']}" in c.answer and f"total length {p['len']}" in c.answer
        if "flags" in p:
            assert f"0x{p['flags']:04x}" == t["tcp.flags"], cid
            assert f"`0x{p['flags']:04x}`" in c.answer and f"{p['sport']} → {p['dport']}" in c.answer
            assert f"header {p['thl']} bytes" in c.answer, cid
        if "icmp" in p:
            ty, co = p["icmp"]
            assert (str(ty), str(co)) == (t["icmp.type"].split(",")[0], t["icmp.code"].split(",")[0])
            assert f"type {ty}, code {co}" in c.answer
            inner = p["inner"]
            assert f":{inner['dport']}." in c.answer, cid
    f1, f2 = (_parse(x) for x in built["fragments"])
    assert f1["mf"] and not f2["mf"] and f1["id"] == f2["id"] and f2["off"] * 8 == f1["len"] - 20
    assert "byte 1480" in _case(cases, "v3-net-pkt-fragments").answer
    assert ledger["packets"]["bad-checksum"]["tshark"][0]["ip.checksum.status"] == "0"
    good = ns._ip4(ns.CLI, ns.SRV, 6, built["bad-checksum"][0][20:])
    assert good != built["bad-checksum"][0] and good[20:] == built["bad-checksum"][0][20:]


# -- DNS model -------------------------------------------------------------------------

def _zone() -> dict[str, list[tuple[str, str]]]:
    z: dict[str, list[tuple[str, str]]] = {}
    for ln in ns.ZONE.splitlines():
        if " IN " not in ln:
            continue
        name, rest = ln.split(None, 1)
        typ, data = rest.split()[1], " ".join(rest.split()[2:])
        fq = "corp.example." if name == "@" else f"{name}.corp.example."
        z.setdefault(fq, []).append((typ, data))
    return z


def _lookup(qname: str, qtype: str) -> tuple[str, list[str]]:
    z = _zone()
    qname = qname.rstrip(".") + "."
    if not qname.endswith("corp.example."):
        return "REFUSED", []
    if qname in z:
        rrs = z[qname]
        if qtype in [t for t, _ in rrs]:
            return "NOERROR", [t for t, _ in rrs if t == qtype]
        cn = [d for t, d in rrs if t == "CNAME"]
        if cn:
            tgt = cn[0] if cn[0].endswith(".") else f"{cn[0]}.corp.example."
            if tgt.endswith("corp.example."):
                return "NOERROR", ["CNAME"] + _lookup(tgt, qtype)[1]
            return "NOERROR", ["CNAME"]
        return "NOERROR", []  # NODATA
    labels = qname.split(".")
    for i in range(1, len(labels) - 2):
        wild = "*." + ".".join(labels[i:])
        if wild in z and qtype in [t for t, _ in z[wild]]:
            return "NOERROR", [qtype]
    return "NXDOMAIN", []


def test_dns(cases: list[ns.NetCase], ledger: dict) -> None:
    D = ledger["dns"]
    for cid in ("nxdomain", "nodata", "cname-chain", "cname-dangling", "wildcard",
                "wildcard-existing", "srv", "mx", "refused-recursion"):
        args = ns.DNS_PLAN[cid][0]
        status, types = _lookup(args[0], args[1])
        assert D[cid]["status"] == status, (cid, status, D[cid]["status"])
        assert [x.split()[3] for x in D[cid]["answer"]] == types, cid
    soa = [ln for ln in ns.ZONE.splitlines() if "SOA" in ln][0]
    neg = min(3600, int(soa.split()[-2]))
    assert D["nxdomain"]["authority"][0].split()[1] == str(neg)
    assert f"for {neg} seconds" in _case(cases, "v3-net-dns-nxdomain").answer
    n = sum(1 for ln in ns.ZONE.splitlines() if " IN " in ln) + 1
    assert D["axfr-allowed"]["axfr_records"] == n and f"{n} records" in \
        _case(cases, "v3-net-dns-axfr-allowed").answer
    assert D["axfr-refused"]["error"] and ns.DNS_PLAN["axfr-refused"][1] == ns.CLI2
    rev = ".".join(reversed(ns.DNS_PLAN["ptr"][0][1].split("."))) + ".in-addr.arpa."
    assert D["ptr"]["answer"][0].startswith(rev)
    pool = sum(1 for ln in ns.ZONE.splitlines() if ln.startswith("pool "))
    assert 12 + 16 * pool > 512 and "tc" in D["truncated"]["flags"].split()
    mx = _case(cases, "v3-net-dns-mx").answer
    assert mx.index("mail.corp.example.") < mx.index("mail-backup.corp.example.")


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[ns.NetCase]) -> None:
    banned = [r"nmap", r"\bscan", r"half-open", r"stealth", r"\b445\b", r"\b3389\b",
              r"\bsmb\b", r"\brdp\b", r"tunnel", r"exfiltrat", r"\btxt\b", r"entropy",
              r"base32", r"\barp\b", r"spoof", r"man-in-the-middle", r"beacon",
              r"segmentation", r"lateral", r"kerberos", r"forward secrecy", r"-ss\b"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-net-")]
    assert len(excluded) == 5 and not ids & set(excluded)
    assert {"train-net-firewall-stateful", "train-net-dns-resolution"} <= ids
    fam = build_report(result)["mixture"]["network"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_lab_cleanup_only_touches_its_own_namespaces(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ledger builder must never delete or kill in namespaces it didn't create."""
    import importlib.util
    import subprocess
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "scripts/build_network_ledger.py"
    spec = importlib.util.spec_from_file_location("build_network_ledger", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    assert set(mod.NS_NAME.values()).isdisjoint({"srv", "cli"})
    assert all(str(mod.RUN_ID) in n for n in mod.NS_NAME.values())
    mod.OWNED.clear()
    mod.lab_down()
    assert calls == []  # nothing created, nothing removed
    mod.OWNED.add(mod.NS_NAME["srv"])
    mod.lab_down()
    touched = {c[3] for c in calls if c[:2] == ["ip", "netns"]}
    assert touched == {mod.NS_NAME["srv"]} and not mod.OWNED


def _shown_bytes(prompt: str) -> list[bytes]:
    out, cur = [], b""
    for line in prompt.splitlines():
        m = re.match(r"^[0-9a-f]{4}  ((?:[0-9a-f]{2} ?)+)$", line)
        if m:
            cur += bytes.fromhex(m.group(1).replace(" ", ""))
        elif cur and (line.startswith("...") or not line.strip() or line.startswith("```")):
            out.append(cur)
            cur = b""
    return out + ([cur] if cur else [])


def test_packet_answers_decode_only_bytes_the_prompt_shows(cases: list[ns.NetCase]) -> None:
    """Rebuild the bytes from each prompt's hex dump: a cut packet is allowed only where the
    answer uses header fields alone (the two large fragments)."""
    built = ns.packets()
    for cid, pkts in built.items():
        c = _case(cases, f"v3-net-pkt-{cid}")
        shown = _shown_bytes(c.prompt)
        assert len(shown) == len(pkts), cid
        for s, full in zip(shown, pkts, strict=True):
            assert full.startswith(s), cid
            if cid == "fragments":
                assert len(s) >= 28, cid  # IP header + UDP header of the first fragment
            else:
                assert s == full, (cid, len(s), len(full))
