"""Security-fundamentals scenarios for the sft_v0.3 fundamentals family.

Hands-on skills whose answers a tool or a computation decides:

* **Unix permissions** — who can read, write, execute, list, create or delete, decided by
  the kernel: scripts/build_fundamentals_ledger.py performs each operation as the stated
  user with `setpriv` and records the result and the real `ls -ln` listing;
* **subnets** — membership, size, host bits and address classes, with Python's
  `ipaddress` (tests re-derive with integer arithmetic);
* **lookalike domains** — mixed-script and ASCII confusables, decoded with `unicodedata`
  and the IDNA codec;
* **account aging** — `/etc/shadow` fields turned into dates by `chage --root`, the
  semantics checked against shadow(5) from shadow-maint.

The benchmark's fundamentals items are concept definitions (`RESERVED`); none is taught.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import random
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/fundamentals_ledger.json"

RESERVED: dict[str, str] = {
    "v1 fund-0001 / v2 fund-0101 / fund-0102 / fund-0105 / fund-0107":
        "CIA triad, defense in depth, least privilege, authentication vs authorization, "
        "preventive vs detective controls",
    "v1 fund-0002..0004 / v2 fund-0103 / 0104 / 0106": "hashing vs encryption, asymmetric "
                                                       "crypto, MFA, salts, non-repudiation",
    "v1 linux-0001 / v2 privesc-0101": "SUID binaries",
}

USERS = {1001: "alice", 1002: "bob", 1003: "carol", 1004: "dave"}
GROUPS = {1001: "alice", 1002: "bob", 1003: "carol", 1004: "dave", 2001: "dev", 2002: "ops"}


@dataclass
class FundCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_fundamentals_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"fundamentals ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. Unix permissions (kernel-decided in the ledger)
# ----------------------------------------------------------------------------------

#: id -> spec. dir = (mode, uid, gid); file = (name, mode, uid, gid) or None;
#: user = (uid, gid, supplementary groups); op in read|write|exec|list|readin|create|delete|umask|setgid
PERM_SPECS: dict[str, dict[str, Any]] = {
    "group-read": {"dir": (0o755, 0, 0), "file": ("report.csv", 0o640, 1001, 2001),
                   "user": (1002, 1002, [2001]), "op": "read"},
    "other-read": {"dir": (0o755, 0, 0), "file": ("report.csv", 0o640, 1001, 2001),
                   "user": (1003, 1003, []), "op": "read"},
    "group-write": {"dir": (0o755, 0, 0), "file": ("report.csv", 0o640, 1001, 2001),
                    "user": (1002, 1002, [2001]), "op": "write"},
    "owner-less": {"dir": (0o755, 0, 0), "file": ("notes.txt", 0o460, 1001, 2001),
                   "user": (1001, 1001, [2001]), "op": "write"},
    "exec-other": {"dir": (0o755, 0, 0), "file": ("backup.sh", 0o755, 1001, 2002),
                   "user": (1003, 1003, []), "op": "exec"},
    "exec-denied": {"dir": (0o755, 0, 0), "file": ("backup.sh", 0o750, 1001, 2002),
                    "user": (1003, 1003, []), "op": "exec"},
    "dir-no-x": {"dir": (0o744, 1001, 2001), "file": ("plan.txt", 0o644, 1001, 2001),
                 "user": (1002, 1002, [2001]), "op": "readin"},
    "dir-711-list": {"dir": (0o711, 1001, 1001), "file": ("public.txt", 0o644, 1001, 1001),
                     "user": (1003, 1003, []), "op": "list"},
    "dir-711-read": {"dir": (0o711, 1001, 1001), "file": ("public.txt", 0o644, 1001, 1001),
                     "user": (1003, 1003, []), "op": "readin"},
    "create-denied": {"dir": (0o755, 1001, 2001), "file": None,
                      "user": (1002, 1002, [2001]), "op": "create"},
    "create-group": {"dir": (0o775, 1001, 2001), "file": None,
                     "user": (1002, 1002, [2001]), "op": "create"},
    "delete-sticky": {"dir": (0o1777, 0, 0), "file": ("job.lock", 0o644, 1001, 1001),
                      "user": (1002, 1002, []), "op": "delete"},
    "delete-nosticky": {"dir": (0o777, 0, 0), "file": ("job.lock", 0o644, 1001, 1001),
                        "user": (1002, 1002, []), "op": "delete"},
    "umask-027": {"dir": (0o755, 1002, 1002), "file": None, "user": (1002, 1002, []),
                  "op": "umask", "umask": 0o027},
    "umask-077": {"dir": (0o755, 1002, 1002), "file": None, "user": (1002, 1002, []),
                  "op": "umask", "umask": 0o077},
    "setgid-dir": {"dir": (0o2775, 0, 2001), "file": None, "user": (1002, 1002, [2001]),
                   "op": "setgid"},
}

OP_TEXT = {"read": "read `{f}`", "write": "write to `{f}`", "exec": "run `{f}`",
           "list": "list the contents of `{d}/`", "readin": "read `{d}/{f}`",
           "create": "create a new file in `{d}/`", "delete": "delete `{d}/{f}`"}


def _mode_str(mode: int, is_dir: bool) -> str:
    out = "d" if is_dir else "-"
    for shift in (6, 3, 0):
        bits = (mode >> shift) & 7
        out += ("r" if bits & 4 else "-") + ("w" if bits & 2 else "-") + ("x" if bits & 1 else "-")
    s = list(out)
    if mode & 0o1000:
        s[9] = "t" if s[9] == "x" else "T"
    if mode & 0o2000:
        s[6] = "s" if s[6] == "x" else "S"
    return "".join(s)


def _class(uid: int, gid: int, groups: list[int], owner: int, group: int) -> str:
    if uid == owner:
        return "owner"
    if group == gid or group in groups:
        return "group"
    return "other"


def _bits(mode: int, cls: str) -> int:
    return (mode >> {"owner": 6, "group": 3, "other": 0}[cls]) & 7


def _perm_case(cid: str, spec: dict[str, Any], e: dict[str, Any], rng: random.Random) -> FundCase:
    dmode, downer, dgroup = spec["dir"]
    uid, gid, groups = spec["user"]
    user = USERS[uid]
    ids = (f"uid={uid}({user}) gid={gid}({GROUPS[gid]}) groups={gid}({GROUPS[gid]})"
           + "".join(f",{g}({GROUPS[g]})" for g in groups))
    d = "/srv/share"
    listing = e["listing"]
    legend = ("Accounts: " + ", ".join(f"{u} = {n}" for u, n in USERS.items())
              + "; groups: 2001 = dev, 2002 = ops.")
    op = spec["op"]
    allowed = e["allowed"]
    if op == "umask":
        um = spec["umask"]
        prompt = (f"{legend}\n`{user}` runs `umask {um:03o}; touch newfile; mkdir newdir` in a "
                  f"directory they own. What permissions do the new file and directory get?")
        fm, dm = 0o666 & ~um, 0o777 & ~um
        a = (f"**`newfile`: {fm:03o} (`{_mode_str(fm, False)}`), `newdir`: {dm:03o} "
             f"(`{_mode_str(dm, True)}`).** New files start from 666 and directories from 777; "
             f"the umask removes bits: 666 & ~{um:03o} = {fm:03o}, 777 & ~{um:03o} = {dm:03o}. "
             f"The kernel produced exactly these: `{e['result']}`."
             + (" Nothing is readable by anyone else — a good default for a private account."
                if um == 0o077 else " Group members can read but not write; others get "
                                    "nothing."))
        return FundCase(f"v3-fund-perm-{cid}", "perm", cid, prompt, a,
                        {"file_mode": fm, "dir_mode": dm}, "intermediate")
    if op == "setgid":
        prompt = (f"{legend}\n```\n$ ls -lnd {d}\n{listing}\n$ id {user}\n{ids}\n```\n`{user}` "
                  f"creates `{d}/draft.txt`. Which group will own the new file?")
        a = (f"**`dev` (2001).** The directory's group execute bit shows `s` — setgid on a "
             f"directory — so new files inherit the directory's group instead of the creator's "
             f"primary group (`{GROUPS[gid]}`). The kernel agreed: the new file's group is "
             f"{e['result']}. That is how shared project directories keep files group-owned.")
        return FundCase(f"v3-fund-perm-{cid}", "perm", cid, prompt, a, {"group": e["result"]},
                        "advanced")
    fname = spec["file"][0] if spec["file"] else "newfile"
    what = OP_TEXT[op].format(f=f"{d}/{fname}" if op in ("read", "write", "exec") else fname, d=d)
    prompt = (f"{legend}\n```\n{listing}\n$ id {user}\n{ids}\n```\nCan `{user}` {what}?")
    verdict = "**Yes.**" if allowed else "**No.**"
    if op in ("read", "write", "exec"):
        _, fmode, fowner, fgroup = spec["file"]
        cls = _class(uid, gid, groups, fowner, fgroup)
        bits = _bits(fmode, cls)
        need = {"read": 4, "write": 2, "exec": 1}[op]
        name = {4: "read (r)", 2: "write (w)", 1: "execute (x)"}[need]
        why = (f"`{user}` is the file's owner" if cls == "owner" else
               f"`{user}` is in the file's group ({GROUPS[fgroup]})" if cls == "group" else
               f"`{user}` is neither the owner nor in group {GROUPS[fgroup]}, so the *other* "
               f"bits apply")
        a = (f"{verdict} {why}: `{_mode_str(fmode, False)[1 + {'owner': 0, 'group': 3, 'other': 6}[cls]:][:3]}` "
             f"— {name} is {'granted' if bits & need else 'not granted'}.")
        if cid == "owner-less":
            a += (" Only one class applies: the owner's bits are used even though the group "
                  "bits (`rw-`) are more generous and alice is in that group. The kernel denied "
                  "the write.")
    elif op == "list":
        a = (f"{verdict} The directory is `{_mode_str(dmode, True)}`: others have `--x`. "
             f"Execute on a directory lets you pass through it to a name you already know; "
             f"listing its contents needs read (`r`).")
    elif op == "readin":
        if cid == "dir-no-x":
            a = (f"{verdict} The file itself is readable (`rw-r--r--`), but the directory is "
                 f"`{_mode_str(dmode, True)}`: `{user}`'s class (group) has `r--` and no `x`. "
                 f"Without execute on the directory you can't reach anything inside it, "
                 f"whatever the file's own permissions say.")
        else:
            a = (f"{verdict} Others have `--x` on the directory — enough to reach "
                 f"`public.txt` by name — and `r` on the file. They just can't list the "
                 f"directory to discover what else is in it.")
    elif op == "create":
        cls = _class(uid, gid, groups, downer, dgroup)
        a = (f"{verdict} Creating a file changes the directory, so it needs write *and* "
             f"execute on the directory. `{user}` is in its {cls} class, which has "
             f"`{_mode_str(dmode, True)[1 + {'owner': 0, 'group': 3, 'other': 6}[cls]:][:3]}`.")
    else:  # delete
        a = (f"{verdict} Deleting a file is a change to the *directory*, not the file — the "
             f"file's own `rw-r--r--` doesn't matter. The directory is "
             f"`{_mode_str(dmode, True)}`: "
             + ("everyone may write, but the trailing `t` is the sticky bit, which allows "
                "deletion only by the file's owner, the directory's owner or root — as on "
                "`/tmp`." if dmode & 0o1000 else
                "world-writable with no sticky bit, so anyone can delete anyone's files in it. "
                "Add the sticky bit (`chmod +t`) to shared directories."))
    a += "" if "kernel" in a else f" (Checked as `{user}`: {'allowed' if allowed else 'denied'}.)"
    return FundCase(f"v3-fund-perm-{cid}", "perm", cid, prompt, a, {"allowed": allowed},
                    "advanced" if cid in ("owner-less", "dir-no-x", "delete-sticky",
                                          "delete-nosticky", "dir-711-list") else "intermediate")


# ----------------------------------------------------------------------------------
# 2. subnets
# ----------------------------------------------------------------------------------

#: (id, kind, network, address or None)
NET_PLAN: list[tuple[str, str, str, str | None]] = [
    ("in-20", "member", "10.20.16.0/20", "10.20.31.200"),
    ("out-20", "member", "10.20.16.0/20", "10.20.32.1"),
    ("in-22", "member", "192.168.4.0/22", "192.168.7.45"),
    ("out-22", "member", "192.168.4.0/22", "192.168.8.10"),
    ("in-12", "member", "172.16.0.0/12", "172.31.250.9"),
    ("out-12", "member", "172.16.0.0/12", "172.32.0.4"),
    ("size-27", "size", "10.8.3.64/27", None),
    ("size-31", "size", "10.255.0.6/31", None),
    ("size-29", "size", "192.168.50.16/29", None),
    ("broad-8", "broad", "10.0.0.0/8", "10.4.2.15"),
    ("hostbits", "hostbits", "192.168.1.0/23", None),
    ("hostbits-2", "hostbits", "10.10.10.64/25", None),
    ("class-cgnat", "class", "100.64.0.0/10", "100.72.14.9"),
    ("class-linklocal", "class", "169.254.0.0/16", "169.254.12.7"),
]


def _net_case(cid: str, kind: str, net: str, addr: str | None, rng: random.Random) -> FundCase:
    if kind == "member":
        assert addr is not None
        n, ip = ipaddress.ip_network(net), ipaddress.ip_address(addr)
        inside = ip in n
        prompt = (f"A firewall rule allows `{net}`. Does it cover `{addr}`?")
        a = (f"**{'Yes' if inside else 'No'}.** `{net}` is {n.network_address}–"
             f"{n.broadcast_address} ({n.num_addresses:,} addresses): a /{n.prefixlen} fixes the "
             f"first {n.prefixlen} bits, so the range ends where the next block "
             f"(`{n.broadcast_address + 1}`) begins. `{addr}` is "
             f"{'inside' if inside else 'outside'} it.")
        return FundCase(f"v3-fund-net-{cid}", "net", kind, prompt, a, {"inside": inside})
    if kind == "size":
        n = ipaddress.ip_network(net)
        hosts = list(n.hosts())
        prompt = f"How many addresses does `{net}` contain, and how many can be assigned to hosts?"
        if n.prefixlen == 31:
            a = (f"**2 addresses, both usable.** A /31 has no room for separate network and "
                 f"broadcast addresses; on point-to-point links both ends use them "
                 f"({hosts[0]} and {hosts[1]}), as RFC 3021 allows.")
        else:
            a = (f"**{n.num_addresses} addresses, {len(hosts)} usable** "
                 f"({hosts[0]}–{hosts[-1]}): 2^(32−{n.prefixlen}) = {n.num_addresses}, minus the "
                 f"network address ({n.network_address}) and the broadcast address "
                 f"({n.broadcast_address}).")
        return FundCase(f"v3-fund-net-{cid}", "net", kind, prompt, a,
                        {"total": n.num_addresses, "usable": len(hosts)})
    if kind == "broad":
        n = ipaddress.ip_network(net)
        prompt = (f"To let the monitoring server `{addr}` reach the database, someone added an "
                  f"allow rule for `{net}`. Is that right?")
        a = (f"**It works but is far too broad.** `{net}` admits {n.num_addresses:,} addresses — "
             f"every host from {n.network_address} to {n.broadcast_address} — to reach the "
             f"database, not just the monitoring server. Allow `{addr}/32` instead, and widen it "
             f"only to the specific subnet that genuinely needs access.")
        return FundCase(f"v3-fund-net-{cid}", "net", kind, prompt, a, {"total": n.num_addresses},
                        "intermediate")
    if kind == "hostbits":
        n = ipaddress.ip_network(net, strict=False)
        given = ipaddress.ip_address(net.split("/")[0])
        prompt = (f"A rule was written as `{net}`, meant to cover the addresses from `{given}` "
                  f"onwards. What range does it really cover?")
        if given == n.network_address:
            a = (f"**{n.network_address}–{n.broadcast_address}, as intended.** `{given}` has no "
                 f"bits set beyond the first {n.prefixlen}, so it is a valid network address "
                 f"for a /{n.prefixlen} ({n.num_addresses} addresses).")
        else:
            a = (f"**{n.network_address}–{n.broadcast_address} — not what was meant.** A "
                 f"/{n.prefixlen} must start on a multiple of {n.num_addresses} addresses; "
                 f"`{given}` has host bits set, so tools either reject it or silently round "
                 f"it down to `{n}`. So it also covers {n.network_address}–{given - 1}, which "
                 f"nobody intended. Write the network address explicitly (or use two rules).")
        return FundCase(f"v3-fund-net-{cid}", "net", kind, prompt, a,
                        {"network": str(n), "valid": given == n.network_address}, "advanced")
    assert addr is not None
    ip = ipaddress.ip_address(addr)
    prompt = f"An alert shows traffic from `{addr}`. Is that a public internet address?"
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        a = ("**No — it's shared address space (100.64.0.0/10), meant for carrier-grade NAT.** "
             "It isn't globally routable (`is_global` is false) but isn't a private RFC 1918 "
             "range either. Traffic that leaves a carrier-grade NAT carries the NAT's public "
             "address, so seeing a 100.64.0.0/10 *source* means the traffic comes from inside a "
             "network that uses the range: the customer side of a provider's NAT, or an internal "
             "overlay, VPN or cloud network that reuses it. Treat it as internal and find which "
             "of your networks uses that range.")
    else:
        a = ("**No — 169.254.0.0/16 is link-local.** A host assigns itself such an address "
             "when it gets no DHCP lease; it is only valid on the local link and never "
             "routed. Traffic from it usually points to a misconfigured host on the same "
             "segment, not an outside source.")
    return FundCase(f"v3-fund-net-{cid}", "net", kind, prompt, a,
                    {"global": ip.is_global, "link_local": ip.is_link_local}, "intermediate")


# ----------------------------------------------------------------------------------
# 3. lookalike domains
# ----------------------------------------------------------------------------------

#: (id, domain shown, the legitimate domain, kind)
DOMAIN_PLAN: list[tuple[str, str, str, str]] = [
    ("cyr-a", "ex\u0430mplebank.com", "examplebank.com", "unicode"),
    ("cyr-oe", "n\u043erthwind-l\u0435dger.com", "northwind-ledger.com", "unicode"),
    ("greek-o", "c\u03bfntoso-pay.net", "contoso-pay.net", "unicode"),
    ("cyr-p", "\u0440ortal-acme.com", "portal-acme.com", "unicode"),
    ("rn-m", "exarnplebank.com", "examplebank.com", "ascii"),
    ("l-1", "pay-c1oud.net", "pay-cloud.net", "ascii"),
    ("zero", "n0rthwind-ledger.com", "northwind-ledger.com", "ascii"),
    ("legit-idn", "m\u00fcnchen-beispiel.de", "m\u00fcnchen-beispiel.de", "legit"),
    ("subdomain", "examplebank.com.account-review.net", "examplebank.com", "subdomain"),
    ("same", "examplebank.com", "examplebank.com", "same"),
]


def _domain_case(cid: str, shown: str, legit: str, kind: str, rng: random.Random) -> FundCase:
    prompt = (f"A link in an e-mail points to `https://{shown}/login`. The organisation's real "
              f"domain is `{legit}`. Is the link's domain the real one?")
    if kind == "unicode":
        odd = [(i, c) for i, c in enumerate(shown) if ord(c) > 127]
        ace = shown.encode("idna").decode()
        chars = "; ".join(f"position {i + 1}: `{c}` is U+{ord(c):04X} {unicodedata.name(c)}"
                          for i, c in odd)
        latin = "a Latin letter" if len(odd) == 1 else "Latin letters"
        a = (f"**No — it only looks the same.** {chars[0].upper() + chars[1:]} — not {latin}. Mixing scripts "
             f"in one label is the warning sign. The name DNS actually resolves is "
             f"`{ace}`, a completely different domain from `{legit}`.")
        facts: dict[str, Any] = {"ace": ace, "codepoints": [ord(c) for _, c in odd]}
    elif kind == "ascii":
        diff = next(i for i, (x, y) in enumerate(zip(shown, legit, strict=False)) if x != y)
        a = (f"**No.** Read it character by character: from position {diff + 1} it has "
             f"`{shown[diff:diff + 2]}` where the real domain has `{legit[diff:diff + 2]}` — "
             f"ordinary ASCII characters chosen to look alike in many fonts. `{shown}` is a "
             f"separate registration.")
        facts = {"diff_at": diff}
    elif kind == "legit":
        ace = shown.encode("idna").decode()
        a = (f"**Yes — and a non-ASCII domain isn't suspicious in itself.** `ü` is U+00FC "
             f"{unicodedata.name('ü')}, an ordinary letter in German names, and every character "
             f"is Latin script. In DNS the name is `{ace}`; what matters is whether that is the "
             f"organisation's registered domain, and here it is.")
        facts = {"ace": ace}
    elif kind == "subdomain":
        reg = ".".join(shown.split(".")[-2:])
        a = (f"**No.** A domain is read from the right: the registered name is `{reg}`, and "
             f"`examplebank.com.` in front is just a subdomain its owner chose. Whoever owns "
             f"`{reg}` controls this link.")
        facts = {"registered": reg}
    else:
        a = (f"**Yes** — every character is plain ASCII and matches `{legit}` exactly. Still "
             f"check the rest of the URL (scheme and path) and, before entering credentials, "
             f"that the browser shows a valid certificate for this name.")
        facts = {}
    return FundCase(f"v3-fund-domain-{cid}", "domain", kind, prompt, a, facts,
                    "advanced" if kind in ("unicode", "subdomain") else "intermediate")


# ----------------------------------------------------------------------------------
# 4. account aging (/etc/shadow)
# ----------------------------------------------------------------------------------

EPOCH = dt.date(1970, 1, 1)
#: id -> (user, password field kind, lastchg date or 0, min, max, warn, inactive, expire date|None, today)
SHADOW_SPECS: dict[str, dict[str, Any]] = {
    "active": {"user": "alice", "pw": "hash", "last": "2026-04-01", "max": 90, "inact": 14,
               "today": "2026-05-15"},
    "warn": {"user": "bob", "pw": "hash", "last": "2026-02-20", "max": 90, "warn": 7,
             "inact": 14, "today": "2026-05-16"},
    "grace": {"user": "carol", "pw": "hash", "last": "2026-01-10", "max": 90, "inact": 30,
              "today": "2026-04-20"},
    "inactive": {"user": "dave", "pw": "hash", "last": "2025-11-01", "max": 90, "inact": 14,
                 "today": "2026-03-10"},
    "noexpiry": {"user": "svc_backup", "pw": "hash", "last": "2024-06-01", "max": None,
                 "today": "2026-05-15"},
    "acct-expired": {"user": "contractor1", "pw": "hash", "last": "2026-03-01", "max": 90,
                     "expire": "2026-04-30", "today": "2026-05-15"},
    "locked": {"user": "erin", "pw": "locked", "last": "2026-03-01", "max": 90,
               "today": "2026-04-01"},
    "nopw": {"user": "nobody2", "pw": "star", "last": "2025-01-01", "max": None,
             "today": "2026-04-01"},
    "mustchange": {"user": "frank", "pw": "hash", "last": 0, "max": 90, "today": "2026-04-01"},
    "minage": {"user": "grace", "pw": "hash", "last": "2026-05-14", "min": 1, "max": 90,
               "today": "2026-05-14"},
    "active-2": {"user": "heidi", "pw": "hash", "last": "2026-03-20", "max": 60, "inact": 7,
                 "today": "2026-04-25"},
    "expired-acct-2": {"user": "temp_audit", "pw": "hash", "last": "2026-01-05", "max": 180,
                       "expire": "2026-02-28", "today": "2026-03-02"},
}


def _days(date: str) -> int:
    return (dt.date.fromisoformat(date) - EPOCH).days


def shadow_line(spec: dict[str, Any], salt: str = "Qw3rTy12") -> str:
    pw = {"hash": f"$y$j9T${salt}$" + "A" * 43, "locked": f"!$y$j9T${salt}$" + "A" * 43,
          "star": "*"}[spec["pw"]]
    last = 0 if spec["last"] == 0 else _days(spec["last"])
    f = [spec["user"], pw, str(last), str(spec.get("min", 0)),
         "" if spec.get("max") is None else str(spec["max"]), str(spec.get("warn", 7)),
         "" if spec.get("inact") is None else str(spec["inact"]),
         "" if spec.get("expire") is None else str(_days(spec["expire"])), ""]
    return ":".join(f)


def _shadow_case(cid: str, spec: dict[str, Any], e: dict[str, Any], rng: random.Random) -> FundCase:
    user, today = spec["user"], dt.date.fromisoformat(spec["today"])
    line = shadow_line(spec)
    prompt = (f"Today is {today:%Y-%m-%d}.\n```\n# grep '^{user}:' /etc/shadow\n{line}\n"
              f"# chage -l {user}\n{e['chage']}\n```\n"
              + _pick(rng, [f"Can `{user}` log in with a password today?",
                            f"What is the state of `{user}`'s password and account?"]))
    last = None if spec["last"] == 0 else dt.date.fromisoformat(spec["last"])
    mx, inact = spec.get("max"), spec.get("inact")
    exp = None if spec.get("expire") is None else dt.date.fromisoformat(spec["expire"])
    pw_exp = last + dt.timedelta(days=mx) if (last and mx) else None
    lock_at = pw_exp + dt.timedelta(days=inact) if (pw_exp and inact is not None) else None
    if spec["pw"] == "locked":
        a = (f"**Locked — password logins fail.** The password field begins with `!` — "
             f"\"the password is locked\", in shadow(5)'s words: the hash after it can't match, so "
             f"password logins fail (other methods such as SSH keys may still work). "
             f"`passwd -u {user}` reverses it.")
        state = "locked"
    elif spec["pw"] == "star":
        a = ("**No usable password — password logins are impossible.** `*` is not a valid crypt(3) "
             "result, so no password can ever match; this is normal for system and service "
             "accounts that never log in with a password.")
        state = "nopassword"
    elif exp and today >= exp:
        a = (f"**The account expired on {exp:%Y-%m-%d} — no login at all** (field 8, shown by chage "
             f"as `Account expires`). That disables the account entirely, whatever the "
             f"password's state; extend it with `chage -E` only if the access is still "
             f"approved.")
        state = "account-expired"
    elif last is None:
        a = ("**Must change at next login — a login is accepted only to set a new password.** "
             "The last-change field is 0, which shadow(5) "
             "defines as \"the user must change their password the next time they log in to "
             "the system\" — chage reports `password must be changed`.")
        state = "must-change"
    elif pw_exp is None:
        a = (f"**Valid, and it never expires — logins work.** There is no maximum age (field 5 "
             f"is empty), so the password never "
             f"expires — `chage` shows `Password expires : never`. Fine for a service account "
             f"only if the password is long and rotated by other means; last changed "
             f"{last:%Y-%m-%d}.")
        state = "no-expiry"
    elif today < pw_exp:
        left = (pw_exp - today).days
        warn = spec.get("warn", 7)
        a = (f"**Valid until {pw_exp:%Y-%m-%d} — logins work.** The password was changed "
             f"{last:%Y-%m-%d} and expires after {mx} days, on "
             f"{pw_exp:%Y-%m-%d} — {left} days from now."
             + (f" That is inside the {warn}-day warning period, so `{user}` is being told to "
                f"change it at each login." if left <= warn else ""))
        if cid == "minage":
            a += (f" It was changed today, and the minimum age is {spec['min']} day, so "
                  f"`{user}` can't change it again until {last + dt.timedelta(days=spec['min']):%Y-%m-%d}.")
        state = "active"
    elif lock_at and today < lock_at:
        a = (f"**Expired, in the grace period — a login is accepted only to change it.** It "
             f"expired on {pw_exp:%Y-%m-%d} ({mx} days after "
             f"{last:%Y-%m-%d}); the inactivity period of {inact} days runs until "
             f"{lock_at:%Y-%m-%d}, during which, per shadow(5), \"the password is still "
             f"accepted, and the user must update their password at the next login\".")
        state = "grace"
    else:
        a = (f"**Expired and past the inactivity period — no password login.** The password "
             f"expired on {pw_exp:%Y-%m-%d} and the {inact}-day inactivity "
             f"period ended on {lock_at:%Y-%m-%d}; after that, per shadow(5), \"the user "
             f"cannot log in and must contact their administrator\" — who resets it "
             f"(`passwd {user}` or `chage -d`).")
        state = "inactive"
    return FundCase(f"v3-fund-shadow-{cid}", "shadow", cid, prompt, a, {"state": state},
                    "advanced" if state in ("grace", "inactive", "must-change") else "intermediate")


def generate(ledger: dict[str, Any]) -> list[FundCase]:
    cases = []
    for cid, spec in PERM_SPECS.items():
        cases.append(_perm_case(cid, spec, ledger["perms"][cid], random.Random(f"fund-perm-{cid}")))
    for cid, kind, net, addr in NET_PLAN:
        cases.append(_net_case(cid, kind, net, addr, random.Random(f"fund-net-{cid}")))
    for cid, shown, legit, kind in DOMAIN_PLAN:
        cases.append(_domain_case(cid, shown, legit, kind, random.Random(f"fund-dom-{cid}")))
    for cid, spec in SHADOW_SPECS.items():
        cases.append(_shadow_case(cid, spec, ledger["shadow"][cid],
                                  random.Random(f"fund-shadow-{cid}")))
    return cases

#: what the kernel must decide for each permission spec (the ledger build checks it)
PERM_EXPECT: dict[str, bool] = {
    "group-read": True, "other-read": False, "group-write": False, "owner-less": False,
    "exec-other": True, "exec-denied": False, "dir-no-x": False, "dir-711-list": False,
    "dir-711-read": True, "create-denied": False, "create-group": True,
    "delete-sticky": False, "delete-nosticky": True, "umask-027": True, "umask-077": True,
    "setgid-dir": True,
}
