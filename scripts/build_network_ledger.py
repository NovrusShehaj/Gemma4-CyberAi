#!/usr/bin/env python
"""Run the network scenarios against real kernels and tools; record what happened.

    sudo python scripts/build_network_ledger.py

Needs root (network namespaces), iproute2, nftables, iptables, tcpdump, socat, tshark
(Wireshark), BIND 9 (`named`, `named-checkzone`) and `dig`. No internet access: everything
runs between two namespaces joined by a veth pair (10.20.0.1 server, 10.20.0.2 and
10.20.0.66 client). Writes data/knowledge/network_ledger.json; `checks` compares every
outcome with the behaviour the scenario was designed to show, and the builder refuses the
ledger if any fails.
"""

from __future__ import annotations

import atexit
import datetime as dt
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import network_scenarios as ns  # noqa: E402

OUT = ROOT / "data/knowledge/network_ledger.json"
PROBE = ROOT / "scripts/net_probe.py"
PY = shutil.which("python3") or "python3"


# The lab's two namespaces are called "srv" and "cli" in this code, but get per-run unique
# kernel names, and only namespaces this run created are ever cleaned up — a host's own
# namespaces (or another run's) are never touched.
RUN_ID = os.getpid()
NS_NAME = {"srv": f"gcl-srv-{RUN_ID}", "cli": f"gcl-cli-{RUN_ID}"}
DEV = {"srv": f"gcs{RUN_ID}", "cli": f"gcc{RUN_ID}"}  # veth ends; <= 15 characters
OWNED: set[str] = set()


def run(cmd: list[str], ns_: str | None = None, **kw: Any) -> subprocess.CompletedProcess[str]:
    full = (["ip", "netns", "exec", NS_NAME[ns_]] if ns_ else []) + cmd
    return subprocess.run(full, capture_output=True, text=True, check=kw.pop("check", True),  # noqa: S603
                          **kw)


def lab_up() -> None:
    lab_down()
    existing = set(run(["ip", "netns", "list"]).stdout.split())
    clash = [n for n in NS_NAME.values() if n in existing] + \
        [d for d in DEV.values() if run(["ip", "link", "show", d], check=False).returncode == 0]
    if clash:
        raise SystemExit(f"refusing to start: {clash} already exist and are not this run's")
    for logical in ("srv", "cli"):
        run(["ip", "netns", "add", NS_NAME[logical]])
        OWNED.add(NS_NAME[logical])
    run(["ip", "link", "add", DEV["srv"], "type", "veth", "peer", "name", DEV["cli"]])
    run(["ip", "link", "set", DEV["srv"], "netns", NS_NAME["srv"]])
    run(["ip", "link", "set", DEV["cli"], "netns", NS_NAME["cli"]])
    run(["ip", "link", "set", DEV["srv"], "address", "02:00:0a:14:00:01"], "srv")
    run(["ip", "link", "set", DEV["cli"], "address", "02:00:0a:14:00:02"], "cli")
    run(["ip", "addr", "add", f"{ns.SRV}/24", "dev", DEV["srv"]], "srv")
    run(["ip", "addr", "add", f"{ns.CLI}/24", "dev", DEV["cli"]], "cli")
    run(["ip", "addr", "add", f"{ns.CLI2}/24", "dev", DEV["cli"]], "cli")
    for logical in ("srv", "cli"):
        run(["ip", "link", "set", DEV[logical], "up"], logical)
        run(["ip", "link", "set", "lo", "up"], logical)


def lab_down() -> None:
    """Remove only the namespaces this run created (and the processes inside them)."""
    for name in sorted(OWNED):
        pids = subprocess.run(["ip", "netns", "pids", name], capture_output=True, text=True,  # noqa: S603,S607
                              check=False).stdout.split()
        for pid in pids:
            subprocess.run(["kill", pid], capture_output=True, check=False)  # noqa: S603,S607
        subprocess.run(["ip", "netns", "del", name], capture_output=True, check=False)  # noqa: S603,S607
        OWNED.discard(name)
    time.sleep(0.2)


atexit.register(lab_down)


def spawn(cmd: list[str], ns_: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(["ip", "netns", "exec", NS_NAME[ns_]] + cmd,  # noqa: S603,S607
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


UDP_ECHO = ("import socket,sys\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            "s.bind(('0.0.0.0',int(sys.argv[1])))\n"
            "while True:\n d,a=s.recvfrom(2048)\n s.sendto(d,a)\n")

TSH = ["tshark", "-o", "ip.check_checksum:TRUE", "-o", "tcp.check_checksum:TRUE",
       "-o", "udp.check_checksum:TRUE"]


def wire_summary(pcap: Path) -> list[str]:
    p = run(TSH + ["-r", str(pcap), "-T", "fields", "-E", "separator=|", "-e", "ip.src",
                   "-e", "ip.dst", "-e", "ip.proto", "-e", "tcp.flags", "-e", "icmp.type",
                   "-e", "icmp.code"], check=False)
    names = {"0x0002": "SYN", "0x0012": "SYN/ACK", "0x0014": "RST/ACK", "0x0004": "RST",
             "0x0010": "ACK"}
    seen: list[str] = []
    for line in p.stdout.splitlines():
        f = line.split("|")
        if len(f) < 6 or not f[0]:
            continue
        src, dst = f[0].split(",")[0], f[1].split(",")[0]
        proto = f[2].split(",")[0]
        if proto == "6":
            kind = f"TCP {names.get(f[3], f[3])}"
        elif proto == "17":
            kind = "UDP datagram"
        elif proto == "1":
            kind = f"ICMP {f[4].split(',')[0]}/{f[5].split(',')[0]}"
        else:
            kind = f"proto {proto}"
        if proto == "6" and kind not in ("TCP SYN", "TCP SYN/ACK", "TCP RST/ACK", "TCP RST"):
            continue  # data, FIN and pure ACKs after a handshake add nothing
        item = f"{src} → {dst} {kind}"
        if item not in seen:
            seen.append(item)
    if any("SYN/ACK" in w for w in seen):  # a connection was set up: later RSTs are teardown
        seen = [w for w in seen if "RST" not in w]
    return seen


def counters(ns_: str) -> dict[str, int]:
    p = run(["nft", "-j", "list", "ruleset"], ns_, check=False)
    out: dict[str, int] = {}
    try:
        items = json.loads(p.stdout or "{}").get("nftables", [])
    except json.JSONDecodeError:
        return out
    for it in items:
        rule = it.get("rule")
        if not rule:
            continue
        for e in rule.get("expr", []):
            if "counter" in e:
                out[f"rule{rule.get('handle')}"] = int(e["counter"]["packets"])
    return out


def firewall() -> dict[str, Any]:
    res: dict[str, Any] = {}
    for cid, p in ns.FW_PLAN.items():
        lab_up()
        procs = []
        for side in ("srv", "cli"):
            for port in p["listen"].get(side, []):
                procs.append(spawn(["socat", f"TCP-LISTEN:{port},fork,reuseaddr",
                                    "SYSTEM:echo hi"], side))
        for port in p["listen"].get("udp", []):
            procs.append(spawn([PY, "-I", "-c", UDP_ECHO, str(port)], "srv"))
        side = p.get("on", "srv")
        if isinstance(p["rules"], str):
            run(["nft", "-f", "-"], side, input=p["rules"])
        elif isinstance(p["rules"], list):
            for c in p["rules"]:
                run(c.split(), side)
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "c.pcap"
            cap = subprocess.Popen(["ip", "netns", "exec", NS_NAME["srv"], "tcpdump", "-i",  # noqa: S603,S607
                                    DEV["srv"], "-n",
                                    "--immediate-mode", "-U", "-w", str(pcap), "ip"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.6)
            probes = []
            for pr in p["probes"]:
                q = {k: v for k, v in pr.items() if k != "from"}
                out = run([PY, "-I", str(PROBE), json.dumps(q)], pr.get("from", "cli"))
                probes.append(json.loads(out.stdout))
            time.sleep(0.4)
            cap.send_signal(signal.SIGINT)
            cap.wait(timeout=10)
            wire = wire_summary(pcap)
        res[cid] = {"probes": probes, "wire": wire, "counters": counters(side)}
        for pr in procs:
            pr.terminate()
        lab_down()
    return res


def decode_packets() -> dict[str, Any]:
    res: dict[str, Any] = {}
    for cid, pkts in ns.packets().items():
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "p.pcap"
            with open(pcap, "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))  # RAW IP
                for i, b in enumerate(pkts):
                    f.write(struct.pack("<IIII", 1767225600 + i, 0, len(b), len(b)) + b)
            cmd = TSH + ["-2", "-r", str(pcap), "-T", "fields", "-E", "occurrence=a", "-E",
                         "separator=|", "-E", "aggregator=,"]
            for fld in ns.TSHARK_FIELDS:
                cmd += ["-e", fld]
            p = run(cmd)
        rows = [{k: v for k, v in zip(ns.TSHARK_FIELDS, ln.split("|"), strict=True) if v}
                for ln in p.stdout.strip().splitlines()]
        res[cid] = {"hex": [b.hex() for b in pkts], "tshark": rows}
    return res


def parse_dig(out: str) -> dict[str, Any]:
    r: dict[str, Any] = {"answer": [], "authority": [], "warning": None, "error": None,
                         "status": None, "flags": None, "axfr_records": None}
    section = None
    records: list[str] = []
    for ln in out.splitlines():
        m = re.search(r"status: (\w+)", ln)
        if m:
            r["status"] = m.group(1)
        m = re.match(r";; flags: ([a-z ]+);", ln)
        if m:
            r["flags"] = m.group(1).strip()
        if ln.startswith(";; WARNING:"):
            r["warning"] = ln[3:].strip()
        if "Transfer failed" in ln:
            r["error"] = ln.lstrip("; ").strip()
        m = re.match(r";; XFR size: (\d+) records", ln)
        if m:
            r["axfr_records"] = int(m.group(1))
        if ln.startswith(";; ANSWER SECTION"):
            section = "answer"
        elif ln.startswith(";; AUTHORITY SECTION"):
            section = "authority"
        elif ln.startswith(";;") or not ln.strip():
            section = None if not ln.strip() else section
            if ln.startswith(";; ADDITIONAL") or ln.startswith(";; Query time"):
                section = None
        elif not ln.startswith(";"):
            rec = " ".join(ln.split())
            if section:
                r[section].append(rec)
            records.append(rec)
    if r["axfr_records"] is not None:
        r["answer"] = records
    else:  # order within an RRset carries no meaning and BIND may rotate it: sort per RRset
        groups: dict[tuple[str, str], list[str]] = {}
        for rec in r["answer"]:
            f = rec.split()
            groups.setdefault((f[0], f[3]), []).append(rec)
        r["answer"] = [x for g in groups.values() for x in sorted(g)]
    return r


def display(cid: str, r: dict[str, Any]) -> list[str]:
    if r["axfr_records"] is not None:
        recs: list[str] = r["answer"]
        return recs[:4] + [f"... ({len(recs) - 5} more records) ..."] + recs[-1:] + \
            [f";; XFR size: {r['axfr_records']} records"]
    if r["error"]:
        return [f"; {r['error']}"]
    lines = [f";; status: {r['status']}", f";; flags: {r['flags']}"]
    if r["warning"]:
        lines.append(f";; {r['warning']}")
    if r["answer"]:
        lines += [";; ANSWER SECTION:"] + (r["answer"] if cid != "truncated"
                                           else r["answer"][:3] + ["..."])
    if r["authority"]:
        lines += [";; AUTHORITY SECTION:"] + r["authority"]
    return lines


def dns() -> dict[str, Any]:
    lab_up()
    res: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "corp.zone").write_text(ns.ZONE)
        (t / "rev.zone").write_text(ns.REVERSE)
        (t / "named.conf").write_text(
            f'options {{ directory "{t}"; pid-file "{t}/named.pid"; listen-on {{ {ns.SRV}; }};\n'
            '  listen-on-v6 { none; }; recursion no; dnssec-validation no;\n'
            f'  allow-transfer {{ {ns.CLI}; }}; }};\n'
            f'zone "corp.example" {{ type primary; file "{t}/corp.zone"; }};\n'
            f'zone "0.20.10.in-addr.arpa" {{ type primary; file "{t}/rev.zone"; }};\n')
        chk = run(["named-checkzone", "corp.example", str(t / "corp.zone")], check=False)
        res["_checkzone"] = chk.stdout.strip().splitlines()[-1] if chk.stdout else chk.stderr
        named = spawn(["named", "-g", "-c", str(t / "named.conf")], "srv")
        for _ in range(50):
            if run(["dig", f"@{ns.SRV}", "+short", "ns1.corp.example"], "cli",
                   check=False).stdout.strip() == ns.SRV:
                break
            time.sleep(0.2)
        for cid, (args, src, _) in ns.DNS_PLAN.items():
            out = run(["dig", f"@{ns.SRV}", *args, "-b", src, "+tries=1", "+time=2"], "cli",
                      check=False).stdout
            r = parse_dig(out)
            r["display"] = display(cid, r)
            res[cid] = r
        named.terminate()
    lab_down()
    return res


def checks_for(L: dict[str, Any]) -> dict[str, bool]:
    c: dict[str, bool] = {}
    for cid, p in ns.FW_PLAN.items():
        got = [x["outcome"] for x in L["firewall"][cid]["probes"]]
        c[f"fw:{cid}"] = got == p["want"]
    c["fw:drop-retransmits"] = list(L["firewall"]["drop"]["counters"].values()) == [3]
    c["fw:dropped-syns-still-captured"] = any(
        "TCP SYN" in w for w in L["firewall"]["drop"]["wire"])
    c["fw:reject-sends-icmp-3-3"] = any("ICMP 3/3" in w for w in
                                        L["firewall"]["reject-default"]["wire"])
    c["fw:tcp-reset-sends-rst"] = any("RST" in w for w in
                                      L["firewall"]["reject-tcp-reset"]["wire"])
    c["fw:admin-prohib-is-3-13"] = any("ICMP 3/13" in w for w in
                                       L["firewall"]["reject-admin-prohib"]["wire"])
    P = L["packets"]
    for cid, v in P.items():
        rows = v["tshark"]
        good = all(r.get(k, "1").split(",")[0] != "0" for r in rows
                   for k in ("ip.checksum.status", "tcp.checksum.status", "udp.checksum.status",
                             "icmp.checksum.status"))
        c[f"pkt:{cid}"] = (not good) if cid == "bad-checksum" else good
    c["pkt:syn-flags"] = P["syn"]["tshark"][0]["tcp.flags"] == "0x0002"
    c["pkt:synack-flags"] = P["synack"]["tshark"][0]["tcp.flags"] == "0x0012"
    c["pkt:rst-flags"] = P["rstack"]["tshark"][0]["tcp.flags"] == "0x0014"
    c["pkt:fragment-offset"] = P["fragments"]["tshark"][1]["ip.frag_offset"] == "185"
    c["pkt:icmp-types"] = P["icmp-port"]["tshark"][0]["icmp.type"] == "3" and \
        P["icmp-admin"]["tshark"][0]["icmp.code"] == "13" and \
        P["ttl-exceeded"]["tshark"][0]["icmp.type"] == "11"
    D = L["dns"]
    c["dns:checkzone"] = D["_checkzone"] == "OK"
    c["dns:nxdomain"] = D["nxdomain"]["status"] == "NXDOMAIN" and \
        D["nxdomain"]["authority"][0].split()[1] == "300"
    c["dns:nodata"] = D["nodata"]["status"] == "NOERROR" and not D["nodata"]["answer"] and \
        " SOA " in D["nodata"]["authority"][0]
    c["dns:cname-chain"] = [x.split()[3] for x in D["cname-chain"]["answer"]] == ["CNAME", "A"]
    c["dns:cname-dangling"] = [x.split()[3] for x in D["cname-dangling"]["answer"]] == ["CNAME"]
    c["dns:wildcard"] = D["wildcard"]["answer"] == \
        ["ci-runner-17.dev.corp.example. 3600 IN A 10.20.0.50"]
    c["dns:wildcard-existing"] = D["wildcard-existing"]["status"] == "NOERROR" and \
        not D["wildcard-existing"]["answer"]
    n_zone = sum(1 for ln in ns.ZONE.splitlines() if " IN " in ln)
    c["dns:axfr-allowed"] = D["axfr-allowed"]["axfr_records"] == n_zone + 1  # SOA twice
    c["dns:axfr-refused"] = bool(D["axfr-refused"]["error"])
    c["dns:ptr"] = D["ptr"]["answer"] == ["25.0.20.10.in-addr.arpa. 3600 IN PTR mail.corp.example."]
    c["dns:srv"] = D["srv"]["answer"] == \
        ["_ldap._tcp.corp.example. 3600 IN SRV 0 100 389 dc1.corp.example."]
    c["dns:mx"] = len(D["mx"]["answer"]) == 2
    c["dns:truncated"] = "tc" in (D["truncated"]["flags"] or "").split()
    c["dns:refused-recursion"] = D["refused-recursion"]["status"] == "REFUSED"
    return c


def version(cmd: list[str], pat: str) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    m = re.search(pat, p.stdout + p.stderr)
    return m.group(1) if m else "?"


def main() -> int:
    L: dict[str, Any] = {"firewall": firewall(), "packets": decode_packets(), "dns": dns()}
    checks = checks_for(L)
    tools = {"kernel": version(["uname", "-r"], r"(\S+)"),
             "nftables": version(["nft", "--version"], r"v([\d.]+)"),
             "iptables": version(["iptables", "--version"], r"v([\d.]+ \(\w+\))"),
             "tshark": version(["tshark", "--version"], r"TShark \(Wireshark\) ([\d.]+)"),
             "bind": version(["named", "-v"], r"BIND ([\d.]+)"),
             "dig": version(["dig", "-v"], r"DiG ([\d.]+)")}
    ledger = {"schema": "gemma-cyber/network-ledger@1",
              "retrieved": dt.date.today().isoformat(), "tools": tools, "checks": checks, **L}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: {tools}; {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
