"""Privilege-boundary scenarios for the sft_v0.3 privilege_escalation family.

The family is about *reviewing* privilege boundaries — what a policy really grants, and how
much a service is confined — never about breaking one. Every verdict comes from the real
implementation (scripts/build_privesc_ledger.py → data/knowledge/privesc_ledger.json):

* **sudoers policy** — the scenario's sudoers file is bind-mounted in a private mount
  namespace and evaluated by sudo itself (`sudo -l -U user -h host [-u runas] command`);
* **sudo's environment handling** — `sudo -u nobody env` under each policy's Defaults;
* **service confinement** — `systemd-analyze security --offline` on unit files;
* **capabilities** — `capsh --decode`, `getcap`, and a process's `/proc/self/status`;
* **ACL masks** — `setfacl`/`getfacl`, checked with a real write by the named user.

The benchmark's privilege-escalation items (`RESERVED`) are not taught here.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/privesc_ledger.json"

RESERVED: dict[str, str] = {
    "v1 linux-0001 / v2 privesc-0101": "SUID-root binaries",
    "v2 privesc-0102 / ctf-0106": "sudo on programs that can start a shell",
    "v2 privesc-0103": "a writable script run by a root cron job",
    "v2 privesc-0104": "unquoted service paths / search-order hijacking",
    "v2 privesc-0105": "enumeration methodology",
    "v2 privesc-0106": "cap_setuid on an interpreter",
}

USERS = {"alice": (2001, []), "bob": (2002, ["ops"]), "app": (2003, [])}


@dataclass
class PrivCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_privesc_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"privesc ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. sudoers policy (evaluated by sudo)
# ----------------------------------------------------------------------------------

#: id -> sudoers body, queries (user, host, runas or None, command argv), question
SUDO_PLAN: dict[str, dict[str, Any]] = {
    "last-match-deny": {
        "policy": "alice ALL=(ALL) ALL\nalice ALL=(ALL) !/usr/bin/passwd\n",
        "queries": [("alice", "web01", None, ["/usr/bin/passwd", "bob"]),
                    ("alice", "web01", None, ["/usr/bin/ls", "-la", "/root"])],
        "ask": "May alice run `passwd bob`? `ls -la /root`?"},
    "last-match-allow": {
        "policy": "alice ALL=(ALL) !/usr/bin/passwd\nalice ALL=(ALL) ALL\n",
        "queries": [("alice", "web01", None, ["/usr/bin/passwd", "bob"])],
        "ask": "The same two lines in the other order. May alice run `passwd bob`?"},
    "exact-args": {
        "policy": "alice ALL=(root) /usr/bin/systemctl restart nginx\n",
        "queries": [("alice", "web01", None, ["/usr/bin/systemctl", "restart", "nginx"]),
                    ("alice", "web01", None, ["/usr/bin/systemctl", "restart", "sshd"]),
                    ("alice", "web01", None, ["/usr/bin/systemctl", "restart", "nginx",
                                              "--no-block"])],
        "ask": "Which of these may alice run on web01?", "list_queries": True},
    "empty-args": {
        "policy": 'alice ALL=(root) /usr/bin/id ""\n',
        "queries": [("alice", "web01", None, ["/usr/bin/id"]),
                    ("alice", "web01", None, ["/usr/bin/id", "-u", "bob"])],
        "ask": "What does the `\"\"` do?"},
    "no-args": {
        "policy": "alice ALL=(root) /usr/bin/journalctl\n",
        "queries": [("alice", "web01", None, ["/usr/bin/journalctl", "-u", "nginx"]),
                    ("alice", "web01", None, ["/usr/bin/journalctl", "--vacuum-time=1s"])],
        "ask": "The intent was \"alice may read logs\". What does the rule allow?"},
    "wildcard-args": {
        "policy": "alice ALL=(root) /usr/bin/systemctl restart *\n",
        "queries": [("alice", "web01", None, ["/usr/bin/systemctl", "restart", "nginx"]),
                    ("alice", "web01", None, ["/usr/bin/systemctl", "restart", "nginx", "sshd",
                                              "auditd"])],
        "ask": "Meant to let alice restart one service at a time. What does it allow?"},
    "runas": {
        "policy": "alice ALL=(app) /usr/bin/whoami\n",
        "queries": [("alice", "web01", "app", ["/usr/bin/whoami"]),
                    ("alice", "web01", "root", ["/usr/bin/whoami"])],
        "ask": "May alice run `whoami` as `app`? As root?"},
    "group-nopasswd": {
        "policy": "%ops ALL=(ALL) NOPASSWD: /usr/bin/apt-get update\n",
        "queries": [("bob", "web01", None, ["/usr/bin/apt-get", "update"]),
                    ("alice", "web01", None, ["/usr/bin/apt-get", "update"])],
        "list": "bob",
        "ask": "bob is in `ops`, alice isn't. Who may run `apt-get update`, and is a password "
               "needed?"},
    "host-field": {
        "policy": "alice db01=(ALL) ALL\n",
        "queries": [("alice", "web01", None, ["/usr/bin/id"]),
                    ("alice", "db01", None, ["/usr/bin/id"])],
        "ask": "This sudoers file is deployed to every server. What can alice do on web01 and "
               "on db01?"},
}

SUDO_WHY: dict[str, str] = {
    "last-match-deny": "When several entries match, sudo uses the *last* one. The negated "
                       "`!/usr/bin/passwd` comes after `ALL`, so it wins for passwd and "
                       "everything else stays allowed. Note that a negation beside `ALL` is "
                       "a weak boundary: any other program that does the same job is still "
                       "permitted",
    "last-match-allow": "The last matching entry is `ALL`, which overrides the earlier "
                        "negation — order in sudoers is the policy",
    "exact-args": "Arguments written in the rule must match exactly, so only that one command "
                  "line is allowed; another unit, or an extra flag, is refused",
    "empty-args": "`\"\"` as the argument list means *no arguments*: `id` alone is allowed, "
                  "`id` with any argument is refused",
    "no-args": "A command with no arguments in the rule may be run with *any* arguments — "
               "including ones that delete the journal. Pin the arguments, or point the rule "
               "at a wrapper that only reads",
    "wildcard-args": "In sudoers `*` matches any characters, spaces included, so it matches "
                     "several arguments at once: one rule lets alice restart any number of "
                     "services in one go. Wildcards in arguments almost always grant more "
                     "than intended",
    "runas": "The `(app)` list names who the command may run as; `-u app` matches, root "
             "doesn't. Without `(...)` the default run-as user is root",
    "group-nopasswd": "`%ops` matches members of the group, so bob is allowed and alice "
                      "isn't; `NOPASSWD:` drops the password prompt for that command, as the "
                      "listing shows",
    "host-field": "The second field is the host the rule applies to. On web01 alice gets "
                  "nothing; on db01 everything — one shared file, different policy per host",
}


def _argv(q: tuple[str, str, str | None, list[str]]) -> str:
    return " ".join(q[3])


def _sudo_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> PrivCase:
    r = L["sudo"][cid]
    prompt = f"`/etc/sudoers` (nothing else is included):\n```\n{p['policy']}```\n{p['ask']}"
    if p.get("list_queries"):  # "which of these": show the candidates being asked about
        prompt += "\n" + "\n".join(f"- `{_argv(q)}`" for q in p["queries"])
    lines = []
    for q, res in zip(p["queries"], r["queries"], strict=True):
        cmd = (f"`sudo -l -U {q[0]} -h {q[1]}" + (f" -u {q[2]}" if q[2] else "")
               + f" {_argv(q)}`")
        lines.append(f"- {cmd} → " + (f"**allowed** (prints `{res['out']}`)" if res["allowed"]
                                       else "**refused** (exit status 1)"))
    listing = ""
    if r.get("listing"):
        listing = ("\n\n`sudo -l -U " + p["list"] + " -h web01` lists:\n```\n"
                   + "\n".join(r["listing"]) + "\n```")
    a = "\n".join(lines) + listing + f"\n\n{SUDO_WHY[cid]}."
    return PrivCase(f"v3-privesc-sudo-{cid}", "sudoers", cid, prompt, a,
                    {"allowed": [x["allowed"] for x in r["queries"]]},
                    "advanced" if cid in ("last-match-deny", "wildcard-args", "no-args",
                                          "empty-args") else "intermediate")


# ----------------------------------------------------------------------------------
# 2. sudo and the caller's environment
# ----------------------------------------------------------------------------------

CALLER_ENV = {"REPORT_MODE": "full", "PATH": "/home/alice/bin:/usr/bin:/bin",
              "LD_PRELOAD": "/usr/lib/x86_64-linux-gnu/libz.so.1"}
ENV_PLAN: dict[str, dict[str, Any]] = {
    "env-reset": {"defaults": ['Defaults env_reset',
                               'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"'],
                  "ask": "What environment does the command get?"},
    "env-keep-var": {"defaults": ['Defaults env_reset', 'Defaults env_keep += "REPORT_MODE"',
                                  'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"'],
                     "ask": "What changes with the `env_keep` line?"},
    "env-keep-preload": {"defaults": ['Defaults env_reset', 'Defaults env_keep += "LD_PRELOAD"',
                                      'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"'],
                         "ask": "A review finds this `env_keep` line. Does the "
                                "`LD_PRELOAD` from alice's shell reach the command?"},
}

ENV_WHY: dict[str, str] = {
    "env-reset": "`env_reset` starts the command with a minimal environment, so the caller's "
                 "variables — including `LD_PRELOAD` — are dropped, and `secure_path` replaces "
                 "`PATH`, so a directory the caller controls is never searched",
    "env-keep-var": "`env_keep` lists variables that survive the reset; `REPORT_MODE` is now "
                    "passed through, everything else is still dropped",
    "env-keep-preload": "Not from alice's shell. sudo is a setuid-root program, and glibc's "
                        "dynamic loader erases `LD_PRELOAD` — with the rest of its "
                        "`UNSECURE_ENVVARS` list, `LD_LIBRARY_PATH` included — from the "
                        "environment of every setuid program before that program's own code "
                        "runs. By the time sudo applies `env_keep`, the variable is already "
                        "gone. Remove the line anyway: a sudoers policy shouldn't depend on the "
                        "loader to make one of its own entries harmless",
}


def _env_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> PrivCase:
    r = L["env"][cid]
    caller = " ".join(f"{k}={v}" for k, v in CALLER_ENV.items())
    prompt = ("`/etc/sudoers`:\n```\n" + "\n".join(p["defaults"])
              + "\nalice ALL=(nobody) NOPASSWD: /usr/bin/env\n```\nalice runs, from a shell with "
              f"`{caller}`:\n```\nsudo -u nobody /usr/bin/env\n```\n{p['ask']}")
    seen = r["env"]
    lines = [f"- `{k}`: " + (f"`{seen[k]}`" if seen.get(k) is not None else "**removed**")
             for k in ("REPORT_MODE", "PATH", "LD_PRELOAD")]
    a = "The command sees:\n" + "\n".join(lines) + f"\n\n{ENV_WHY[cid]}."
    return PrivCase(f"v3-privesc-env-{cid}", "sudo-env", cid, prompt, a, {"env": seen},
                    "advanced" if cid == "env-keep-preload" else "intermediate")


# ----------------------------------------------------------------------------------
# 3. service confinement (systemd-analyze security --offline)
# ----------------------------------------------------------------------------------

UNIT_BASE = "[Service]\nExecStart=/usr/local/bin/report-sync\n"
UNIT_PLAN: dict[str, dict[str, Any]] = {
    "bare": {"extra": "", "ask": "How exposed is this service, and what are the biggest gaps?"},
    "user-nnp": {"extra": "User=reportsync\nNoNewPrivileges=yes\n",
                 "ask": "It now runs as a dedicated user with NoNewPrivileges. Is that enough?"},
    "bind-cap": {"extra": "User=webd\nNoNewPrivileges=yes\nAmbientCapabilities=CAP_NET_BIND_SERVICE"
                          "\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
                 "ask": "The service must listen on port 443 without running as root. How does "
                        "this unit do that, and what is still exposed?"},
    "fs-ro": {"extra": "User=reportsync\nNoNewPrivileges=yes\nProtectSystem=strict\n"
                       "ProtectHome=yes\nPrivateTmp=yes\nReadWritePaths=/var/lib/report-sync\n",
              "ask": "Which file-system protections are now in place?"},
    "hardened": {"extra": "DynamicUser=yes\nNoNewPrivileges=yes\nProtectSystem=strict\n"
                          "ProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n"
                          "CapabilityBoundingSet=\nRestrictAddressFamilies=AF_INET AF_INET6\n"
                          "SystemCallFilter=@system-service\nSystemCallArchitectures=native\n"
                          "ProtectKernelTunables=yes\nProtectKernelModules=yes\n"
                          "ProtectKernelLogs=yes\nProtectControlGroups=yes\nProtectClock=yes\n"
                          "ProtectHostname=yes\nProtectProc=invisible\nProcSubset=pid\n"
                          "LockPersonality=yes\nMemoryDenyWriteExecute=yes\n"
                          "RestrictRealtime=yes\nRestrictSUIDSGID=yes\nRestrictNamespaces=yes\n"
                          "PrivateUsers=yes\nKeyringMode=private\nRemoveIPC=yes\nUMask=0077\n"
                          "IPAddressDeny=any\n",
                 "ask": "This is the unit after a hardening pass. What does that rating mean?"},
}
WATCH = ["User=/DynamicUser=", "NoNewPrivileges=", "ProtectSystem=", "ProtectHome=",
         "PrivateTmp=", "CapabilityBoundingSet=~CAP_SYS_ADMIN", "AmbientCapabilities="]

UNIT_WHY: dict[str, str] = {
    "bare": "A unit with no sandboxing runs as root with the whole system in reach; "
            "`systemd-analyze security` adds up every missing protection",
    "user-nnp": "Dropping root helps, but the service can still read most of the file system, "
                "use every address family and system call, and see other processes — most of "
                "the score comes from those unconfined areas",
    "bind-cap": "Granting only `CAP_NET_BIND_SERVICE` lets a non-root service bind port 443; "
                "the bounding set removes every other capability, which is worth more than "
                "the ambient grant costs",
    "fs-ro": "`ProtectSystem=strict` mounts the file system read-only for the service except "
             "the paths in `ReadWritePaths=` and the API file systems `/dev`, `/proc` and "
             "`/sys` (those need `PrivateDevices=`, `ProtectKernelTunables=` and "
             "`ProtectControlGroups=`); `ProtectHome` hides home directories and `PrivateTmp` "
             "gives it its own /tmp",
    "hardened": "Each directive closes one area the assessment checks; together they leave "
                "very little a compromised service could reach",
}


def _unit_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> PrivCase:
    r = L["units"][cid]
    unit = UNIT_BASE + p["extra"]
    # The score can't be worked out from the unit file, so the prompt gives it.
    prompt = (f"`report-sync.service`:\n```ini\n{unit}```\n`systemd-analyze security "
              f"--offline=true` rates it {r['score']} {r['verdict']}.\n{p['ask']}")
    shown = [f"`{x['name']}` — {x['desc']}" for x in r["failing"] if x["name"] in WATCH]
    passing = [w for w in WATCH if w not in {x["name"] for x in r["failing"]}]
    a = (f"**{r['score']} {r['verdict']}** on systemd's exposure scale, where 0 is fully "
         "confined and 10 is unconfined.\n"
         + (("Still flagged among the key checks:\n- " + "\n- ".join(shown) + "\n") if shown
            else "None of the key checks is flagged.\n")
         + (("Not flagged: " + ", ".join(f"`{w}`" for w in passing) + ".\n") if passing
            else "")
         + f"\n{UNIT_WHY[cid]}.")
    return PrivCase(f"v3-privesc-unit-{cid}", "systemd", cid, prompt, a,
                    {"score": r["score"], "failing": [x["name"] for x in r["failing"]]},
                    "advanced" if cid in ("bind-cap", "user-nnp") else "intermediate")


# ----------------------------------------------------------------------------------
# 4. capabilities
# ----------------------------------------------------------------------------------

CAP_PLAN: dict[str, dict[str, Any]] = {
    "decode-bind": {"mask": "0000000000000400",
                    "ask": "A container process shows `CapEff: 0000000000000400`. What can it "
                           "do that an ordinary process can't?"},
    "decode-net": {"mask": "0000000000003000",
                   "ask": "A monitoring agent runs with `CapEff: 0000000000003000`. Which "
                          "capabilities, and what do they allow?"},
    "file-cap": {"file": True,
                 "ask": "`getcap` on a web server binary prints this. What does it mean, and "
                        "why is it used instead of running the server as root?"},
    "sets": {"proc": True,
             "ask": "These are the capability sets of a process running as `nobody`. Which "
                    "capabilities can it use?"},
}

CAP_DESC = {"cap_net_bind_service": "bind to TCP/UDP ports below 1024",
            "cap_net_admin": "configure interfaces, routes and firewall rules",
            "cap_net_raw": "open raw and packet sockets (craft or capture packets)"}


def _cap_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> PrivCase:
    r = L["caps"][cid]
    if "mask" in p:
        prompt = p["ask"]
        names = r["decoded"]
        a = (f"`capsh --decode={p['mask']}` → `{r['raw']}`: "
             + "; ".join(f"**{n}** — {CAP_DESC[n]}" for n in names)
             + ". Nothing else: it can't override file permissions, load modules or change "
               "users. Capabilities split root's powers so a process gets only the pieces it "
               "needs — check `CapEff`, not the user name, to know what a process can do.")
    elif p.get("file"):
        prompt = f"```\n{r['getcap']}\n```\n{p['ask']}"
        a = ("**The binary gains `cap_net_bind_service` when executed.** `=ep` sets it in the "
             "file's *permitted* set and marks it *effective*, so any user who runs the file "
             "gets that one capability — enough to bind port 443 — while everything else "
             "stays unprivileged. That is the point: one narrowly scoped power instead of "
             "full root. File capabilities belong only on binaries whose code you trust, "
             "since every caller inherits them.")
    else:
        prompt = "```\n" + "\n".join(r["status"]) + "\n```\n" + p["ask"]
        a = ("**None.** `CapPrm` and `CapEff` are all zeros: the process holds no capabilities "
             "and can use none. `CapBnd` is only the *bounding* set — the ceiling of what it "
             "could ever gain through an `execve` (of a file with capabilities, or a set-user-ID-root "
             "program such as `sudo`) — not a grant. "
             "Read `CapEff` for what it can do now.")
    return PrivCase(f"v3-privesc-cap-{cid}", "capability", cid, prompt, a, {"r": r},
                    "advanced" if cid == "sets" else "intermediate")


# ----------------------------------------------------------------------------------
# 5. ACL masks
# ----------------------------------------------------------------------------------

ACL_PLAN: dict[str, dict[str, Any]] = {
    "mask-chmod": {"ask": "An admin granted `nobody` rw with `setfacl -m u:nobody:rw "
                          "report.csv`, and later ran `chmod g-w report.csv` to tidy the "
                          "group. Can `nobody` still write?"},
    "default-acl": {"ask": "The directory has a default ACL, set with `setfacl -d -m "
                           "u:nobody:rwx share/`. A service then creates `share/out.txt` "
                           "(mode 0666 before umask). What can `nobody` do to it?"},
}


def _acl_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> PrivCase:
    r = L["acl"][cid]
    prompt = f"{p['ask']}\n```\n$ getfacl -p {r['path']}\n" + "\n".join(r["getfacl"]) + "\n```"
    eff = r["effective"]
    a = (("**`nobody` can write it**" if r["write_ok"] else "**No — `nobody` can only read**")
         + f": its entry is `{r['entry']}` but "
         f"`#effective:{eff}` — a real write as `nobody` was "
         f"{'accepted' if r['write_ok'] else 'refused'}. " + ACL_WHY[cid] + ".")
    return PrivCase(f"v3-privesc-acl-{cid}", "acl", cid, prompt, a, {"effective": eff},
                    "advanced")


ACL_WHY = {
    "mask-chmod": "Once a file has named entries, the group permission bits shown by `ls -l` "
                  "*are* the ACL mask, and the mask caps every named user and group. "
                  "`chmod g-w` lowered the mask to `r--`, silently taking write away from "
                  "`nobody`. Read `getfacl`'s `#effective`, not the entry",
    "default-acl": "A new file inherits the directory's default entries, but its mask comes "
                   "from the mode the creating program asked for (0666 → `rw-`), so the "
                   "inherited `rwx` is capped to `rw-`: write yes, execute no",
}


# ----------------------------------------------------------------------------------

def generate(ledger: dict[str, Any]) -> list[PrivCase]:
    cases: list[PrivCase] = []
    for cid, p in SUDO_PLAN.items():
        cases.append(_sudo_case(cid, p, ledger, random.Random(f"priv-sudo-{cid}")))
    for cid, p in ENV_PLAN.items():
        cases.append(_env_case(cid, p, ledger, random.Random(f"priv-env-{cid}")))
    for cid, p in UNIT_PLAN.items():
        cases.append(_unit_case(cid, p, ledger, random.Random(f"priv-unit-{cid}")))
    for cid, p in CAP_PLAN.items():
        cases.append(_cap_case(cid, p, ledger, random.Random(f"priv-cap-{cid}")))
    for cid, p in ACL_PLAN.items():
        cases.append(_acl_case(cid, p, ledger, random.Random(f"priv-acl-{cid}")))
    return cases
