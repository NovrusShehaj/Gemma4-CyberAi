"""Scenarios for the sft_v0.3 insufficient-evidence family.

Each asks a question about concrete evidence and computes whether the evidence can answer
it. Four kinds, each with cases that *can* be answered, so the family teaches calibration
rather than reflexive refusal:

* **source limits** — is the thing asked for even recorded by this log type? The fields
  an answer lists come from the verified formats in log_format_ledger.json (nginx
  `combined`, sshd, sudo) and OSSEM's Windows field lists;
* **coverage gaps** — does "no entries" mean "nothing happened"? A cron heartbeat shows
  whether logging was running through the window;
* **baselines** — is there enough history to call a count unusual? (mean, sample standard
  deviation, z-score);
* **scan scope** — what did an nmap scan actually check? Real nmap 7.94 output from a
  network namespace, and nmap's own list of the ports it scanned
  (data/knowledge/evidence_ledger.json, built by scripts/build_evidence_ledger.py).

The benchmarks test trivial-evidence attribution (malware family, APT, CVE, zero-day,
named attack); `RESERVED` lists those items, and no scenario asks for attribution.
"""

from __future__ import annotations

import datetime as dt
import json
import random
import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gemma_cyber.data import log_scenarios as ls

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/evidence_ledger.json"

RESERVED: dict[str, str] = {
    "v3 v3-ev-*": "one DNS query, one firewall drop, one OOM kill, one 404, one PowerShell start",
    "v2 insuf-0101..0108": "vague alert → malware family; truncated scan → CVE; 'slow PC'; one "
                           "GET → breach; IP → APT; generic detection → CVE; exploit command; "
                           "SIEM volume spike → named attack",
    "v1 insuf-0001/0002": "single alert → malware family; one firewall deny → attacker",
    "v3 v3-fp-4625-plaintext / v3-fp-tls-privkey": "passwords in 4625; decrypting TLS",
}


@dataclass
class EvCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    answerable: bool = False
    difficulty: str = "intermediate"


def load_evidence_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"evidence ledger has failed checks: {bad}")
    return ledger


def _block(lines: list[str]) -> str:
    return "```\n" + "\n".join(lines) + "\n```"


def _hms(t: dt.datetime) -> str:
    return f"{t:%H:%M:%S}"


def _hm(t: dt.datetime) -> str:
    return f"{t:%H:%M}"


# ----------------------------------------------------------------------------------
# 1. source limits
# ----------------------------------------------------------------------------------

#: nginx variable -> what it holds (variable names are checked against the ledger format)
NGINX_GLOSS = {
    "remote_addr": "the connecting address",
    "remote_user": "the HTTP Basic-auth user name",
    "time_local": "the time",
    "request": "the request line",
    "status": "the status code",
    "body_bytes_sent": "the response body size",
    "http_referer": "the Referer header",
    "http_user_agent": "the User-Agent",
}

#: (key, source, answerable, question)
SOURCE_QUESTIONS: list[tuple[str, str, bool, str]] = [
    ("nginx-user", "nginx", False, "Which account logged in with these requests?"),
    ("nginx-body", "nginx", False, "What did the client submit in these POST requests?"),
    ("nginx-duration", "nginx", False, "How long did the server take to answer each request?"),
    ("nginx-client-direct", "nginx", True, "Which address sent these requests?"),
    ("nginx-client-lb", "nginx", False, "Which client address sent these requests?"),
    ("nginx-referer", "nginx", True, "Which page sent the visitor to the download?"),
    ("nginx-content", "nginx", False, "Did the export response contain customer records?"),
    ("sshd-commands", "sshd", False, "What did the user do after logging in?"),
    ("sshd-key", "sshd", True, "Which key did the user authenticate with?"),
    ("sshd-key-password", "sshd", False, "Which SSH key did the user authenticate with?"),
    ("sshd-duration", "sshd", False, "How long did this SSH session last?"),
    ("sudo-output", "sudo", False, "What did this command change or print?"),
    ("sudo-who", "sudo", True, "Who ran this command, and with whose privileges?"),
    ("win4740-ip", "windows", False, "From which IP address did the failed logons come?"),
    ("win4740-account", "windows", True, "Which account was locked out, and where did the "
                                         "failed attempts come from?"),
    ("win4624-activity", "windows", False, "What did the user do during this logon session?"),
    ("win4624-source", "windows", True, "Where did this logon come from?"),
    ("win4624-console", "windows", False, "From which remote address did this logon come?"),
    ("win4648-success", "windows", False, "Did the logon to the target server succeed?"),
    ("win4732-member", "windows", True, "Which account was added to the group?"),
    ("win4720-reason", "windows", False, "Was this account creation approved, and why was it "
                                         "made?"),
    ("win4625-source", "windows", True, "Which machine did the failed logons come from?"),
]


def _win_fields(log_ledger: dict[str, Any], eid: str, use: list[str]) -> str:
    known = log_ledger["windows_events"][eid]["fields"]
    for f in use:
        if f not in known:
            raise ValueError(f"{f} not a field of {eid}")
    return ", ".join(f"`{f}`" for f in use)


def _source_case(i: int, topic: str, src: str, answerable: bool, question: str,
                 L: dict[str, Any], E: dict[str, Any], rng: random.Random,
                 P: ls.Pools) -> EvCase:
    R = ls.Render(L)
    t = dt.datetime(2026, rng.randint(1, 11), rng.randint(1, 28), rng.randint(8, 18),
                    rng.randint(0, 59), rng.randint(0, 59))
    ctx = ""
    lines: list[str] = []
    facts: dict[str, Any] = {}
    if src == "nginx":
        names = re.findall(r"\$(\w+)", L["nginx"]["combined"])
        recorded = ", ".join(f"{NGINX_GLOSS[n]} (`${n}`)" for n in names)
        ip = P.ext()
        lb = P.internal() if topic == "nginx-client-lb" else None
        ua = rng.choice(ls._BROWSER_UAS)
        if topic in ("nginx-user", "nginx-body"):
            reqs = [("POST /login HTTP/1.1", 401, 54), ("POST /login HTTP/1.1", 401, 54),
                    ("POST /login HTTP/1.1", 302, 0)]
        elif topic == "nginx-referer":
            reqs = [("GET /downloads/setup-4.2.exe HTTP/1.1", 200, rng.randint(4_000_000, 9_000_000))]
        elif topic == "nginx-content":
            reqs = [("GET /admin/export?format=csv HTTP/1.1", 200, rng.randint(80_000, 400_000))]
        else:
            reqs = [("GET /api/v1/status HTTP/1.1", 200, rng.randint(90, 400)),
                    ("GET /api/v1/items?page=2 HTTP/1.1", 200, rng.randint(2000, 9000))]
        referer = f"https://partner{rng.randint(2, 9)}.example/news/launch" \
            if topic == "nginx-referer" else "-"
        for req, st, size in reqs:
            t += dt.timedelta(seconds=rng.randint(1, 20))
            lines.append(R.nginx(t, lb or ip, req, st, size, ua, referer=referer))
        if topic == "nginx-client-lb":
            ctx = f"nginx runs behind a load balancer at {lb}."
        head = f"The combined format records {recorded}."
        where, shows = "", ""
        if topic == "nginx-user":
            where = ("the application's authentication log. `$remote_user` is filled only for "
                     "HTTP Basic authentication — it is `-` here, as for any form login")
            shows = ("two 401s and then a 302 from the same address, so one attempt probably "
                     "succeeded — but not as whom")
        elif topic == "nginx-body":
            where = ("application or WAF logs, or — for the future — a custom `log_format` "
                     "that adds nginx's `$request_body` variable")
            shows = f"three POSTs to `/login` from {ip}, with their status codes"
        elif topic == "nginx-duration":
            where = ("a custom `log_format` with nginx's `$request_time` variable, or the "
                     "application's own timing logs")
            shows = "when each request was logged and what status and size it returned"
        elif topic == "nginx-client-lb":
            where = (f"a log of the `X-Forwarded-For` header (`$http_x_forwarded_for`) or "
                     f"nginx's realip module, set to trust {lb}; otherwise the load "
                     f"balancer's own logs")
            shows = (f"`$remote_addr` is {lb} on every line — the load balancer, the "
                     f"immediate peer, not the client")
        elif topic == "nginx-content":
            where = "the application's audit log or the export job's records"
            shows = (f"the export returned 200 with {lines[0].split()[9]} bytes — data was "
                     f"sent, but the log can't say what it contained")
        if answerable and topic == "nginx-client-direct":
            a = (f"**Yes, it's recorded.** The first field of each line is `$remote_addr`, "
                 f"the connecting address: **{ip}** sent both requests. No proxy sits in "
                 f"front of this server, so that is the client itself.")
        elif answerable:
            a = (f"**Yes, it's recorded.** `$http_referer` is the Referer header the browser "
                 f"sent: the visitor came from **{referer}**. Browsers can omit or trim it "
                 f"and clients can forge it, so treat it as a claim.")
        else:
            missing = {"nginx-user": "The account a login form was submitted for isn't among "
                                     "them",
                       "nginx-body": "The request body isn't among them",
                       "nginx-duration": "How long a request took isn't among them",
                       "nginx-content": "What a response contained isn't among them — only "
                                        "its size",
                       "nginx-client-lb": "The address field is there, but it holds the "
                                          "load balancer's address"}[topic]
            verdict = ("**Not from this log as configured.**" if topic == "nginx-client-lb"
                       else "**Not in this log.**")
            a = (f"{verdict} {head} {missing}.\n\n"
                 f"**What it does show:** {shows}.\n\n**Where to get it:** {where}.")
        facts = {"fields": names}
        if topic == "nginx-client-direct":  # the answer relies on this, so the prompt says it
            ctx = ("nginx access log, combined format. Clients reach this server directly — "
                   "there is no proxy or load balancer in front of it.")
        ctx = ctx or "nginx access log, combined format."
    elif src == "sshd":
        host, user, ip = rng.choice(ls.LINUX_HOSTS), rng.choice(ls.PEOPLE), P.internal()
        method = "publickey" if topic == "sshd-key" else "password"
        fp = ls._fingerprint(rng)
        lines.append(R.sshd(t, host, P.pid(), accepted=True, method=method, user=user, ip=ip,
                            port=P.port(), key=f"ED25519 {fp}" if method == "publickey" else None))
        rec = ("the result, the method, the user, the source address and port"
               + (", and for keys the key type and fingerprint" if method == "publickey" else ""))
        if topic == "sshd-key":
            a = (f"**Yes, it's recorded.** For key logins sshd appends the key type and "
                 f"fingerprint: `{user}` used **ED25519 `{fp}`**. Match it against the "
                 f"fingerprints of the keys in `~{user}/.ssh/authorized_keys` "
                 f"(`ssh-keygen -lf`).")
        elif topic == "sshd-key-password":
            a = (f"**No key was used.** The line says `Accepted password`: {user} logged in "
                 f"with a password, so there is no key to identify. For key logins sshd "
                 f"would have logged `Accepted publickey` and the key's fingerprint.")
        else:
            absent = {"sshd-commands": ("what was run in the session",
                                         "auditd or process accounting on the host; the shell "
                                         "history file exists too, but the user controls it"),
                       "sshd-duration": ("when the session ended",
                                         "the matching session-end entry later in the log, or "
                                         "`last` (from wtmp)")}[topic]
            a = (f"**Not in this line.** sshd's authentication message records {rec} — "
                 f"{absent[0]} isn't part of it.\n\n**What it does show:** `{user}` logged in "
                 f"with a password from {ip} at {_hms(t)}.\n\n**Where to get it:** {absent[1]}.")
        facts = {"user": user}
        ctx = f"auth.log from {host}."
    elif src == "sudo":
        host, user = rng.choice(ls.LINUX_HOSTS), rng.choice(ls.PEOPLE)
        cmd = rng.choice(["/usr/bin/sed -i s/^PermitRootLogin.*/PermitRootLogin no/ "
                          "/etc/ssh/sshd_config", "/usr/bin/tee /etc/motd",
                          "/usr/bin/systemctl reload nginx"])
        tty = f"pts/{rng.randint(0, 5)}"
        lines.append(R.sudo(t, host, user, tty=tty, pwd=f"/home/{user}", command=cmd))
        fields = ", ".join(f"`{f.split('=')[0]}`" for f in L["sudo"]["fields"])
        if answerable:
            a = (f"**Yes, it's recorded.** The line starts with the invoking user, "
                 f"**`{user}`**, and `USER=root` is the account the command ran as; `TTY` "
                 f"({tty}) and `PWD` say where it was run from.")
        else:
            a = (f"**Not in this log.** sudo records who ran what — the invoking user and "
                 f"{fields} — not the command's effect or output.\n\n"
                 f"**What it does show:** `{user}` ran `{cmd}` as root on {tty} at "
                 f"{_hms(t)}.\n\n**Where to get it:** the file itself (its contents, "
                 f"modification time, a backup or configuration-management diff), auditd "
                 f"file-watch rules, or sudo's session recording if it is enabled.")
        facts = {"user": user}
        ctx = f"auth.log from {host}."
    else:
        dc, ws, srv = rng.choice(ls.WIN_DC), rng.choice(ls.WIN_WS), rng.choice(ls.WIN_SRV)
        user = rng.choice(ls.PEOPLE)
        lt_net, lt_int = R.logon_type("Network"), R.logon_type("Interactive")
        ip = P.internal()
        if topic.startswith("win4740"):
            lines.append(R.win(t, dc, "4740", TargetUserName=user, TargetDomainName=ws,
                               SubjectUserName=f"{dc}$"))
            fl = _win_fields(L, "4740", list(L["windows_events"]["4740"]["fields"]))
            if answerable:
                a = (f"**Yes, both are recorded.** `TargetUserName` is the locked account, "
                     f"**`{user}`**; `TargetDomainName` — despite its name — holds the computer "
                     f"the failed attempts came from, **{ws}**.")
            else:
                a = (f"**Not in this event.** 4740's fields are {fl}: none holds an IP "
                     f"address.\n\n**What it does show:** the attempts came from the computer "
                     f"**{ws}** (in `TargetDomainName`).\n\n**Where to get it:** the 4625 "
                     f"events for `{user}` — they record `IpAddress` and `WorkstationName` — "
                     f"or DHCP/DNS records for {ws}.")
        elif topic.startswith("win4624"):
            lt = lt_int if topic == "win4624-console" else lt_net
            src_ip = "127.0.0.1" if topic == "win4624-console" else ip
            wsn = srv if topic == "win4624-console" else ws
            lines.append(R.win(t, srv, "4624", TargetUserName=user, LogonType=str(lt),
                               IpAddress=src_ip, WorkstationName=wsn))
            if topic == "win4624-source":
                a = (f"**Yes, it's recorded.** `LogonType={lt}` is a network logon; "
                     f"`IpAddress` **{ip}** and `WorkstationName` **{ws}** identify the "
                     f"source.")
            elif topic == "win4624-console":
                a = (f"**There isn't one.** `LogonType={lt}` is an interactive logon at "
                     f"{srv}'s own console, and `IpAddress` is 127.0.0.1 — local. No remote "
                     f"address exists to find. The question is who logged on locally at "
                     f"{_hm(t)}: someone at the physical or virtual (hypervisor) console, or a "
                     f"`runas` from a session already on {srv}, which is also logon type 2 — "
                     f"the event's `LogonProcessName` (`seclogo` for runas) tells them apart.")
            else:
                title = E["ossem_4688"]["title"]
                a = (f"**Not in this event.** 4624 records the logon itself — who "
                     f"(`TargetUserName`), how (`LogonType`) and from where (`IpAddress`, "
                     f"`WorkstationName`) — not what happened afterwards.\n\n"
                     f"**What it does show:** `{user}` logged on to {srv} over the network "
                     f"from {ip} at {_hms(t)}.\n\n**Where to get it:** process-creation "
                     f"events (4688, `{title}`) on {srv}, where that auditing is enabled, or "
                     f"EDR telemetry.")
        elif topic == "win4648-success":
            lines.append(R.win(t, ws, "4648", SubjectUserName=user,
                               TargetUserName=f"{user}_adm", TargetServerName=srv,
                               ProcessName=r"C:\Windows\System32\runas.exe"))
            title = R.title("4648")
            a = (f"**Not from this event.** 4648 (`{title}`) is logged on {ws}, where the "
                 f"credentials were supplied; it records the attempt (`SubjectUserName`, "
                 f"`TargetUserName`, `TargetServerName`), not the outcome.\n\n"
                 f"**Where to get it:** {srv}'s Security log — a 4624 for `{user}_adm` at "
                 f"that time means it succeeded, a 4625 that it failed.")
        elif topic == "win4732-member":
            sid = ls._sid(rng, rng.randint(1003, 1019))
            new = rng.choice(["bkagent", "monitor01", "updsvc"])
            lines.append(R.win(t, srv, "4720", SubjectUserName=f"adm_{user}",
                               TargetUserName=new, TargetSid=sid))
            t2 = t + dt.timedelta(seconds=rng.randint(10, 50))
            lines.append(R.win(t2, srv, "4732", SubjectUserName=f"adm_{user}", MemberName="-",
                               MemberSid=sid, TargetUserName="Administrators"))
            a = (f"**Yes, via the SID.** 4732's `MemberName` is `-`, as is usual for local "
                 f"groups, but `MemberSid` is {sid} — the `TargetSid` of the account created a "
                 f"moment earlier, **`{new}`**, which is now in `Administrators`.")
            facts["member"] = new
        elif topic == "win4720-reason":
            sid = ls._sid(rng, rng.randint(1003, 1019))
            lines.append(R.win(t, srv, "4720", SubjectUserName=f"adm_{user}",
                               TargetUserName="svc_export", TargetSid=sid))
            a = (f"**Not in this event.** 4720 records who created which account "
                 f"(`SubjectUserName` `adm_{user}`, `TargetUserName`, `TargetSid`), not why "
                 f"or under what approval.\n\n**Where to get it:** the change or ticket "
                 f"system, or ask `{user}`; if no record exists, treat the account as "
                 f"unexplained.")
        else:  # win4625-source
            for _ in range(2):
                t += dt.timedelta(seconds=rng.randint(5, 60))
                lines.append(R.win(t, srv, "4625", TargetUserName=user, WorkstationName=ws,
                                   IpAddress=ip, LogonType=str(lt_net),
                                   Status=R.status("STATUS_LOGON_FAILURE"),
                                   SubStatus=R.status("STATUS_WRONG_PASSWORD")))
            a = (f"**Yes, it's recorded.** `WorkstationName` is **{ws}** and `IpAddress` "
                 f"**{ip}** — the machine the attempts came from.")
        ctx = "Windows Security events exported from the SIEM."
    q = f"{ctx}\n\n{_block(lines)}\n{question}"
    return EvCase(f"v3-insuf-source-{topic}", "source", topic, q, a, facts, answerable,
                  "advanced" if src == "windows" else "intermediate")


# ----------------------------------------------------------------------------------
# 2. coverage gaps (absence of evidence)
# ----------------------------------------------------------------------------------

HEARTBEAT_CMD = "/usr/local/bin/healthcheck"
COVERAGE_PLAN = ["intact", "gap", "login", "intact", "gap", "login", "gap-login", "intact",
                 "gap", "login", "intact", "gap", "gap-login"]


def _coverage_case(i: int, variant: str, L: dict[str, Any], E: dict[str, Any],
                   rng: random.Random, P: ls.Pools) -> EvCase:
    R = ls.Render(L)
    host = ls.LINUX_HOSTS[i % len(ls.LINUX_HOSTS)]
    start = dt.datetime(2026, rng.randint(1, 11), rng.randint(1, 28), rng.randint(0, 4), 0, 0)
    w0, w1 = start + dt.timedelta(minutes=15), start + dt.timedelta(minutes=75)
    beats = [start + dt.timedelta(minutes=5 * k) for k in range(19)]  # every 5 minutes
    gap = None
    if variant.startswith("gap"):
        g0 = rng.randint(5, 10)
        g1 = g0 + rng.randint(4, 7)
        gap = (beats[g0 - 1], beats[g1])  # last beat before, first beat after
        beats = beats[:g0] + beats[g1:]
    events: list[tuple[dt.datetime, str]] = []
    for b in beats:
        events.append((b, f"{R.syslog_ts(b)} {host} CRON[{P.pid()}]: "
                          + E["cron"]["format"] % ("root", "CMD", HEARTBEAT_CMD)))
    user = rng.choice(ls.PEOPLE)
    outside = start + dt.timedelta(minutes=rng.choice([3, 82, 88]), seconds=rng.randint(0, 59))
    events.append((outside, R.sshd(outside, host, P.pid(), accepted=True, method="publickey",
                                   user=user, ip=P.internal(), port=P.port(),
                                   key=f"ED25519 {ls._fingerprint(rng)}")))
    login = None
    if variant in ("login", "gap-login"):
        lo, hi = (w0, w1)
        while True:
            login = lo + dt.timedelta(seconds=rng.randint(60, int((hi - lo).total_seconds()) - 60))
            if gap is None or not (gap[0] < login < gap[1]):
                break
        events.append((login, R.sshd(login, host, P.pid(), accepted=True, method="password",
                                     user=rng.choice(ls.PEOPLE), ip=P.ext(), port=P.port())))
    events.sort()
    lines = [e[1] for e in events]
    q = (f"Syslog from {host}; cron runs `{HEARTBEAT_CMD}` every 5 minutes.\n\n{_block(lines)}\n"
         f"Did anyone log in over SSH between {_hm(w0)} and {_hm(w1)}?")
    if gap:
        missed = int((gap[1] - gap[0]).total_seconds() // 300) - 1
        gap_txt = (f"the heartbeat stops after {_hm(gap[0])} and resumes at {_hm(gap[1])} — "
                   f"{missed} expected runs missing, so nothing was logged (or kept) for that "
                   f"stretch")
    if variant == "intact":
        a = rng.choice([
            f"**No SSH logins are recorded in that window — and here the absence means "
            f"something.** The cron heartbeat appears every 5 minutes without a break from "
            f"{_hm(beats[0])} to {_hm(beats[-1])}, so logging was working throughout. The "
            f"only login in the excerpt, at {_hms(outside)}, is outside the window.\n\n"
            f"**Limits:** this is one host's local log; a login that was never logged "
            f"(e.g. by a tampered sshd) would not appear, so central logs are the stronger "
            f"record.",
            f"**No — none is recorded, and logging was demonstrably running.** First check "
            f"that the log could have recorded one: the 5-minute heartbeat is unbroken from "
            f"{_hm(beats[0])} to {_hm(beats[-1])}. Within {_hm(w0)}–{_hm(w1)} there is no "
            f"`Accepted` line; the {_hms(outside)} login falls outside it.\n\n"
            f"**Limits:** a local log shows only what this host chose to write; compare with "
            f"the central copy if the answer matters.",
        ])
    elif variant == "gap":
        a = rng.choice([
            f"**Can't tell.** No login appears between {_hm(w0)} and {_hm(w1)}, but "
            f"{gap_txt}. Absence of entries during a logging gap is not evidence that "
            f"nothing happened.\n\n**Next:** find out why logging stopped (rsyslog or disk "
            f"problems, a reboot — or deliberate interference); check other sources for "
            f"that stretch: central log copies, `last`/wtmp, network flows to port 22.",
            f"**Unknown — part of the window wasn't logged.** The 5-minute heartbeat is the "
            f"tell: {gap_txt}. No `Accepted` line between {_hm(w0)} and {_hm(w1)} proves "
            f"nothing for those minutes.\n\n**Next:** explain the gap first (a restart? a "
            f"full disk? someone stopping the logger?), then look for that stretch in "
            f"forwarded logs, wtmp (`last`) and flow records for port 22.",
        ])
    elif variant == "login":
        assert login is not None
        a = (f"**Yes.** A password login at {_hms(login)} is inside the window, and the "
             f"heartbeat shows logging was working throughout. (The {_hms(outside)} login is "
             f"outside it.)")
    else:
        assert login is not None
        a = (f"**Yes — at least one.** A password login at {_hms(login)} falls inside the "
             f"window. But {gap_txt}: there may have been others that left no record.")
    return EvCase(f"v3-insuf-coverage-{variant}-{i:02d}", "coverage", variant, q, a,
                  {"gap": [g.isoformat() for g in gap] if gap else None,
                   "login": login.isoformat() if login else None},
                  variant in ("intact", "login"), "intermediate")


# ----------------------------------------------------------------------------------
# 3. baselines
# ----------------------------------------------------------------------------------

BASELINE_PLAN = ["short", "normal", "high", "short", "normal", "high", "short", "normal",
                 "high", "short", "normal", "high"]


def _baseline_case(i: int, variant: str, rng: random.Random) -> EvCase:
    host = ls.LINUX_HOSTS[(i * 3) % len(ls.LINUX_HOSTS)]
    mu, sd = rng.randint(40, 400), rng.randint(6, 30)
    days = 2 if variant == "short" and i % 2 else 3 if variant == "short" else 14
    hist = [max(0, int(rng.gauss(mu, sd))) for _ in range(days)]
    m, s = statistics.mean(hist), (statistics.stdev(hist) if len(hist) > 1 else 0.0)
    if variant == "high":
        today = int(m + s * rng.uniform(4.5, 8))
    elif variant == "normal":
        today = int(m + s * rng.uniform(-1.2, 1.2))
    else:
        today = int(m * rng.uniform(1.4, 2.2))
    end = dt.date(2026, rng.randint(2, 11), rng.randint(15, 28))
    rows = [f"{end - dt.timedelta(days=days - k):%Y-%m-%d}  {v}" for k, v in enumerate(hist)]
    rows.append(f"{end:%Y-%m-%d}  {today}   <- today")
    q = (f"Daily count of failed SSH logins on {host}:\n\n{_block(rows)}\n"
         f"Is today's count unusual?")
    z = (today - m) / s if s else 0.0
    if variant == "short":
        rel = ("higher than every one of them" if today > max(hist)
               else "above their average but not above all of them")
        a = rng.choice([
            f"**Not enough history to say.** {days} earlier days ({', '.join(map(str, hist))}) "
            f"can't show how much the count normally varies, so {today} can't be judged "
            f"against it — it's {rel}, and ordinary day-to-day variation could do that.\n\n"
            f"**What would settle it:** a few weeks of the same count, compared like with "
            f"like (weekdays with weekdays), or a fixed alert threshold the team already "
            f"trusts.",
            f"**Can't judge it from {days} days.** Today's {today} is {rel} "
            f"({', '.join(map(str, hist))}), but with so few points there is no measure of "
            f"normal spread — a standard deviation from {days} values means little.\n\n"
            f"**Collect more:** two or more weeks of daily counts (or the same weekday over "
            f"several weeks), then compare.",
        ])
    else:
        stats = (f"Over the previous {days} days the mean is {m:.1f} and the sample standard "
                 f"deviation {s:.1f}; today's {today} is {z:+.1f} standard deviations from "
                 f"the mean")
        if variant == "high":
            a = (f"**Yes, clearly unusual.** {stats} — well beyond the common rule of thumb "
                 f"of 3.\n\n**What it does and doesn't mean:** the volume is anomalous; the "
                 f"count alone doesn't say why. Break it down by source address and target "
                 f"account next.")
        else:
            a = (f"**No — within normal variation.** {stats}, inside the range the last "
                 f"{days} days already show.\n\n**Limit:** a normal total can still hide a "
                 f"change in *who* is failing; this count can't show that.")
    return EvCase(f"v3-insuf-baseline-{variant}-{i:02d}", "baseline", variant, q, a,
                  {"hist": hist, "today": today, "z": round(z, 1)}, variant != "short",
                  "advanced" if variant != "short" else "intermediate")


# ----------------------------------------------------------------------------------
# 4. scan scope
# ----------------------------------------------------------------------------------

def parse_port_ranges(spec: str) -> set[int]:
    out: set[int] = set()
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out.update(range(int(a), int(b or a) + 1))
    return out


def _scan_case(scan_id: str, e: dict[str, Any], rng: random.Random, P: ls.Pools) -> EvCase:
    scanned = parse_port_ranges(e["tcp_ports_scanned"])
    ip = P.ext()
    out = e["output"].replace("localhost (127.0.0.1)", ip).replace("127.0.0.1", ip)
    q_port, proto, kind = e["ask_port"], e["ask_proto"], e["kind"]
    opened = e["open"]
    head = f"`nmap -sT -Pn {ip}` returned:\n\n```\n{out}\n```\n"
    if kind == "all":
        q = head + "Is anything else listening on this host?"
    else:
        q = head + f"Is port {q_port}/{proto} open on {ip}?"
    shown = ", ".join(f"{p}/tcp" for p in opened)
    n_closed = int(re.search(r"Not shown: (\d+) closed", out).group(1))  # type: ignore[union-attr]
    if kind == "open":
        a = (f"**Yes.** `{q_port}/tcp` is listed as `open` — the scan completed a TCP "
             f"connection to it.")
    elif kind == "closed":
        a = rng.choice([
            f"**No — at the time of the scan it was closed.** {q_port} is among the 1,000 "
            f"ports a default nmap scan checks, it isn't listed, and `Not shown: {n_closed} "
            f"closed tcp ports (conn-refused)` means the host refused the connection on each "
            f"of them. The only open ports were {shown}.",
            f"**Closed, as of this scan.** A default scan covers {q_port}; it isn't in the "
            f"PORT list, so it was one of the {n_closed} ports that answered with a refusal "
            f"(`conn-refused`). Open were {shown} — and a later scan could differ if a "
            f"service starts.",
        ])
    elif kind == "unscanned":
        a = (f"**Unknown — it wasn't scanned.** A default nmap scan checks the 1,000 most "
             f"common TCP ports (here: `Not shown: {n_closed} closed` plus "
             f"{len(opened)} open), and {q_port} isn't one of them, so its absence from the "
             f"output says nothing.\n\n**Check it directly:** `nmap -sT -Pn -p {q_port} {ip}`.")
    elif kind == "udp":
        a = (f"**Unknown — UDP wasn't scanned.** `-sT` is a TCP connect scan; it never "
             f"probes UDP, so {q_port}/udp can't appear in this output either way.\n\n"
             f"**Check it with a UDP scan:** `nmap -sU -p {q_port} {ip}` (UDP results are "
             f"often `open|filtered`, because silence is ambiguous).")
    else:
        a = (f"**Unknown beyond these ports.** The scan checked the 1,000 most common TCP "
             f"ports and found {shown} open; the other {65535 - len(scanned)} TCP ports and "
             f"all UDP ports weren't checked.\n\n**To answer it:** "
             f"`nmap -sT -Pn -p 1-65535 {ip}` for every TCP port, and a UDP scan (`-sU`) "
             f"for the UDP services you care about.")
    return EvCase(f"v3-insuf-scan-{scan_id}", "scan", kind, q, a,
                  {"open": opened, "ask": q_port, "proto": proto,
                   "in_default": q_port in scanned}, kind in ("open", "closed"), "advanced")


# ----------------------------------------------------------------------------------
# generation
# ----------------------------------------------------------------------------------

def generate(log_ledger: dict[str, Any], ledger: dict[str, Any]) -> list[EvCase]:
    banned = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ls.benchmark_text()))
    cases = []
    for i, (key, src, ans, question) in enumerate(SOURCE_QUESTIONS):
        rng = random.Random(f"sft_v0.3-insuf-source-{key}")
        cases.append(_source_case(i, key, src, ans, question, log_ledger, ledger, rng,
                                  ls.Pools(rng, banned)))
    for i, variant in enumerate(COVERAGE_PLAN):
        rng = random.Random(f"sft_v0.3-insuf-coverage-{i}")
        cases.append(_coverage_case(i, variant, log_ledger, ledger, rng, ls.Pools(rng, banned)))
    for i, variant in enumerate(BASELINE_PLAN):
        cases.append(_baseline_case(i, variant, random.Random(f"sft_v0.3-insuf-baseline-{i}")))
    for scan_id in sorted(ledger["scans"]):
        rng = random.Random(f"sft_v0.3-insuf-scan-{scan_id}")
        cases.append(_scan_case(scan_id, ledger["scans"][scan_id], rng, ls.Pools(rng, banned)))
    return cases
