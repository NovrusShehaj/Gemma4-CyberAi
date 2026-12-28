"""One connection attempt, run inside a network namespace by build_network_ledger.py.

    ip netns exec NS python3 -I scripts/net_probe.py '{"to": "10.20.0.1", "port": 22}'

Prints {"outcome": connected | reply | timeout | <errno name>, "detail": strerror}.
TCP: connect(). UDP: connect(), send, recv (ICMP errors surface on recv). ICMP: one echo
request over a raw socket (needs root), waiting for the matching echo reply.
"""

import errno
import json
import os
import select
import socket
import struct
import sys
import time

TIMEOUT = 2.5


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = int(sum(struct.unpack(f"!{len(b) // 2}H", b)))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _err(e: OSError) -> dict:
    return {"outcome": errno.errorcode.get(e.errno or 0, str(e.errno)), "detail": e.strerror}


def tcp(p: dict) -> dict:
    s = socket.socket()
    s.settimeout(TIMEOUT)
    if p.get("src"):
        s.bind((p["src"], 0))
    try:
        s.connect((p["to"], p["port"]))
        return {"outcome": "connected", "detail": None}
    except TimeoutError:
        return {"outcome": "timeout", "detail": None}
    except OSError as e:
        return _err(e)
    finally:
        s.close()


def udp(p: dict) -> dict:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect((p["to"], p["port"]))
        s.send(b"probe")
        data = s.recv(512)
        return {"outcome": "reply", "detail": data.decode(errors="replace")}
    except TimeoutError:
        return {"outcome": "timeout", "detail": None}
    except OSError as e:
        return _err(e)
    finally:
        s.close()


def icmp(p: dict) -> dict:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ident = os.getpid() & 0xFFFF
    msg = struct.pack("!BBHHH", 8, 0, 0, ident, 1) + b"echo-probe"
    msg = msg[:2] + struct.pack("!H", _csum(msg)) + msg[4:]
    s.sendto(msg, (p["to"], 0))
    end = time.monotonic() + TIMEOUT
    while (left := end - time.monotonic()) > 0:
        r, _, _ = select.select([s], [], [], left)
        if not r:
            break
        pkt = s.recv(1024)
        ihl = (pkt[0] & 0xF) * 4
        typ, _, _, rid, _ = struct.unpack("!BBHHH", pkt[ihl:ihl + 8])
        if typ == 0 and rid == ident:
            return {"outcome": "reply", "detail": None}
    return {"outcome": "timeout", "detail": None}


if __name__ == "__main__":
    probe = json.loads(sys.argv[1])
    fn = {"tcp": tcp, "udp": udp, "icmp": icmp}[probe.get("proto", "tcp")]
    print(json.dumps(fn(probe)))
