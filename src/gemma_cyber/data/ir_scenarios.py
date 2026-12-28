"""Incident-response scenarios for the sft_v0.3 incident_response family.

Every fact an answer states was produced by a real tool (scripts/build_ir_ledger.py →
data/knowledge/ir_ledger.json):

* **live process triage** — suspicious processes started in a private PID/mount/network
  namespace (scripts/ir_proc_lab.py); `ps`, `readlink /proc/PID/{exe,cwd}`, `ss`,
  `/proc/PID/{environ,maps,fd}` report on them; kernel-thread facts from the host itself;
* **cron schedules** found while hunting persistence — next run times from `croniter`;
* **timelines** across time zones and DST — Python `zoneinfo` and GNU `date`, both on the
  IANA tz database;
* **login records** — `wtmp`/`btmp` files written with `utmpdump -r`, read with `last` and
  `lastb` (util-linux);
* **phishing triage** — DKIM signatures made and verified with `dkimpy`;
* **package verification** — `dpkg --verify` against a package database.

The benchmark's incident-response items (`RESERVED`) are not taught here.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/ir_ledger.json"

RESERVED: dict[str, str] = {
    "v1 ir-0001 / v2 ir-0101": "isolate rather than power off a ransomware host",
    "v2 ir-0102": "the NIST incident-response lifecycle phases",
    "v2 ir-0103": "order of volatility",
    "v2 ir-0104": "scope and initial access before reimaging",
    "v2 ir-0105 / ir-0108": "token revocation, MFA, BEC prevention",
    "v2 ir-0106": "web shell response vs business continuity",
    "v2 ir-0107": "chain of custody",
    "v2 ad-0107 / ad-0108": "gMSA, resetting krbtgt twice",
    "v2 evi-0103": "timestomping ($STANDARD_INFORMATION vs $FILE_NAME)",
    "v2 evi-0105 / evi-0106 / evi-0107": "exfiltration staging, correlation vs causation",
    "v1 log-0003 / v2 evi-0104": "impossible travel, MFA push approval",
    "v2 privesc-0103": "a writable script run by a root cron job",
}


@dataclass
class IRCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_ir_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"IR ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. live process triage
# ----------------------------------------------------------------------------------

PS_HEAD = "    PID    PPID USER     COMMAND         COMMAND"


def _ps(r: dict[str, Any]) -> str:
    return f"{r['pid']:>7} {r['ppid']:>7} {r['user']:<8} {r['comm']:<15} {r['args']}"


PROC_ASK = {
    "fake-kworker": "Kernel worker threads look like this on every Linux host. Is this one "
                    "real?",
    "fake-sshd": "Is this an SSH daemon process?",
    "shm-binary": "What stands out, and what would you collect?",
    "listener": "Which process owns the listener, and as whom does it run?",
    "deleted-exe": "What does `(deleted)` mean here, and what do the hashes tell you?",
    "deleted-open-file": "The log file is gone from disk. Is its content gone too?",
    "orphan": "Its parent PID is 1. Was it started at boot?",
    "environ": "What does this environment tell you about how it was launched?",
    "preload": "What is this library doing in the process?",
    "child-shell": "Read the process tree. What deserves a closer look?",
    "packet-socket": "What kind of socket is this, and why does it matter?",
    "comm-truncation": "`top` lists this process as `systemd-journal`. Is it the journal "
                       "daemon?",
}


def _proc_case(cid: str, L: dict[str, Any], rng: random.Random) -> IRCase:
    d = L["proc"]["cases"][cid]
    r = d["row"]
    p = r["pid"]
    K = L["proc"]["kernel_thread"]
    shown = [f"$ ps -eo pid,ppid,user,comm,args\n{PS_HEAD}\n{_ps(r)}"]
    if cid in ("fake-kworker", "fake-sshd", "shm-binary", "deleted-exe", "child-shell",
               "packet-socket", "listener", "comm-truncation"):
        shown.append(f"$ readlink /proc/{p}/exe\n{d['exe']}")
    if cid == "shm-binary":
        shown.append(f"$ readlink /proc/{p}/cwd\n{d['cwd']}")
    if cid == "deleted-exe":
        shown.append(f"$ sha256sum /proc/{p}/exe /usr/bin/sleep\n{d['exe_hash']}  /proc/{p}/exe\n"
                     f"{d['sleep_hash']}  /usr/bin/sleep")
    if cid == "listener":
        shown.insert(0, "$ ss -tlnp\n" + "\n".join(d["ss"]))
    if cid == "packet-socket":
        shown.insert(0, "$ ss -0 -p\n" + "\n".join(d["ss"]))
    if cid == "deleted-open-file":
        shown.append(f"$ ls -l /proc/{p}/fd   (abridged)\n" + "\n".join(d["fds"]))
    if cid in ("environ", "preload"):
        shown.append(f"$ tr '\\0' '\\n' < /proc/{p}/environ | grep -E '^(HIST|LD_)'\n"
                     + "\n".join(d["environ"]))
    if cid == "preload":
        shown.append(f"$ grep libsys /proc/{p}/maps | awk '{{print $6}}' | sort -u\n"
                     + "\n".join(d["maps"]))
    if cid == "child-shell":
        tree = [r] + d["children"] + d["grandchildren"]
        shown[0] = (f"$ ps -eo pid,ppid,user,comm,args\n{PS_HEAD}\n"
                    + "\n".join(_ps(x) for x in tree))
    prompt = ("Triage output from a Linux server:\n```\n" + "\n\n".join(shown) + "\n```\n"
              + PROC_ASK[cid])
    a = PROC_WHY[cid](d, K)
    hard = cid in ("fake-kworker", "deleted-open-file", "preload", "packet-socket", "orphan")
    return IRCase(f"v3-ir-proc-{cid}", "process", cid, prompt, a,
                  {"pid": p, "exe": d["exe"]}, "advanced" if hard else "intermediate")


def _fd_num(d: dict[str, Any]) -> str:
    return str(d["fds"][0].split()[0])


PROC_WHY: dict[str, Any] = {
    "fake-kworker": lambda d, K: (
        f"**No — it is a user process wearing a kernel thread's name.** Its executable is "
        f"`{d['exe']}` and its parent is PID {d['row']['ppid']}. A genuine kernel thread has no "
        f"executable at all (`readlink /proc/PID/exe` fails) and its parent is PID 2, "
        f"`{K['pid2_comm']}`. The brackets are just "
        f"characters in argv, and `comm` (`{d['row']['comm']}` here) only starts out as the "
        "executable's name — a process can rename itself (`prctl(PR_SET_NAME)`). "
        "`/proc/PID/exe` is what really runs: hash and collect it, then look at what started "
        "the parent."),
    "fake-sshd": lambda d, K: (
        f"**No.** The arguments say `{d['row']['args']}`, but `comm` is "
        f"`{d['row']['comm']}` and the executable is `{d['exe']}`. argv[0] is set by whoever "
        "starts a program and can say anything; `comm` starts as the executable's name but "
        "the process can change it too (`prctl(PR_SET_NAME)`); `/proc/PID/exe` is the "
        "kernel's link to the file actually running. A real sshd session process would resolve to the sshd binary (and descend "
        "from the sshd listener)."),
    "shm-binary": lambda d, K: (
        f"**It runs from `{d['exe']}`** — a hidden directory on `/dev/shm`, a RAM-backed "
        "tmpfs that ordinary software doesn't execute from, and its working directory is "
        f"the same place (`{d['cwd']}`). The name `{d['row']['comm']}` is meant to look "
        f"routine. Copy the binary out (`cp /proc/{d['row']['pid']}/exe ...`), hash it, and "
        "list the rest of the hidden directory."),
    "listener": lambda d, K: (
        f"**`socat`, PID {d['row']['pid']}, running as `{d['row']['user']}`**, listens on "
        f"0.0.0.0:4444 on every interface; its arguments show it accepts TCP and runs "
        f"`SYSTEM:true` for each connection — a program-per-connection relay, which is how a "
        "bind shell is wired. The executable resolves to "
        f"`{d['exe']}`. Tie every unexpected listener to a PID, a user and a binary this "
        "way, then ask why that account runs it."),
    "deleted-exe": lambda d, K: (
        "**The file was removed after the process started; the binary itself is still "
        "there.** The kernel keeps a deleted file's data while something uses it, and "
        f"`/proc/{d['row']['pid']}/exe` still points at it: `cp /proc/{d['row']['pid']}/exe "
        "recovered.bin` gets the bytes back. The two hashes are identical, so "
        f"`{d['exe'].split()[0]}` was a renamed copy of `/usr/bin/sleep` — which only the hash "
        "revealed. A program running from `/tmp` whose file has since been deleted is worth "
        "chasing on its own."),
    "deleted-open-file": lambda d, K: (
        f"**No — it is still readable through the open descriptor.** File descriptor "
        f"{_fd_num(d)} of PID {d['row']['pid']} still references the deleted file, so "
        f"`cat /proc/{d['row']['pid']}/fd/{_fd_num(d)}` reads it back — copy it out now "
        f"(`cp /proc/{d['row']['pid']}/fd/{_fd_num(d)} recovered.log`), before the process "
        "exits and closes it. The directory entry is gone, but the data stays allocated until "
        "the last descriptor closes — which is also why deleted-but-open files keep using "
        "disk space (`df` and `du` disagree)."),
    "orphan": lambda d, K: (
        "**Not necessarily.** PPID 1 means its original parent exited and the process was "
        "re-parented to init (or to a subreaper). A shell that starts a program in the "
        "background and then exits leaves exactly this — the usual way to detach a process. "
        "To learn when it started, use its start time (`ps -o lstart`), not its PPID."),
    "environ": lambda d, K: (
        f"**Whoever launched it set history-disabling variables:** `{d['environ'][0]}` and "
        f"`{d['environ'][1]}` — deliberate choices, not defaults. The environment alone can't "
        "say where they were set. If the launching shell itself ran with them, it recorded "
        "nothing; if they were set only for this command (`env HISTFILE=/dev/null HISTSIZE=0 "
        "…`), that shell's own history is untouched and may hold the very command line. Check "
        "`.bash_history`, and other records (auth logs, process accounting, EDR telemetry) "
        "either way."),
    "preload": lambda d, K: (
        f"**It was injected with `{d['environ'][0]}`.** The dynamic loader maps every "
        "library in LD_PRELOAD into the process before its own libraries, and `maps` shows "
        f"`{d['maps'][0]}` loaded into `sleep` — a program that needs no such library. A "
        "preloaded library can replace any libc function the program calls. Copy and hash "
        "the library, and check `/etc/ld.so.preload`, which does the same for every "
        "process."),
    "child-shell": lambda d, K: (
        f"**The `backup-agent` process (PID {d['row']['pid']}) has spawned a shell**, "
        f"`{d['children'][0]['args']}`, which runs `{d['grandchildren'][0]['args']}`. Also "
        f"note that `backup-agent` is only argv[0]: `comm` is `{d['row']['comm']}` and the "
        f"executable is `{d['exe']}` running `/opt/backup-agent/agent.py`. Check whether that "
        "service is supposed to start shells at all, read the script, and see what the "
        "shell ran."),
    "packet-socket": lambda d, K: (
        f"**A raw packet socket (`p_raw`), owned by `{d['row']['comm']}` PID {d['row']['pid']}.** An "
        "AF_PACKET socket receives every frame on the interface, before the firewall — "
        "it is how sniffers work. The process calls itself `netmon`, but argv[0] is "
        f"cosmetic: the executable is `{d['exe']}` running `/opt/netmon/netmon.py`. Confirm "
        "whether a monitoring tool is expected here before anything else."),
    "comm-truncation": lambda d, K: (
        f"**No.** The kernel keeps only the first 15 characters of a process name, so "
        f"`{d['exe'].rsplit('/', 1)[-1]}` shows up as `{d['row']['comm']}` — exactly what "
        "the real `systemd-journald` looks like too. The executable gives it away: "
        f"`{d['exe']}`, not `/usr/lib/systemd/systemd-journald`. Compare `exe`, not names; "
        "a long name that truncates to a system daemon's is a cheap disguise."),
}


# ----------------------------------------------------------------------------------
# 2. cron schedules (croniter)
# ----------------------------------------------------------------------------------

#: id -> (file, cron line, found at (UTC), number of next runs to list, question)
CRON_PLAN: dict[str, tuple[str, str, str, int, str]] = {
    "every-7": ("/etc/cron.d/sysstat-upd", "*/7 * * * * root /usr/local/bin/.sysd --sync",
                "2026-03-02T14:50:00", 5, "Does it run every 7 minutes?"),
    "dom-or-dow": ("/etc/cron.d/rotate-keys", "0 3 1 * 5 root /opt/rk/rotate.sh",
                   "2026-03-02T12:00:00", 5, "On which days does it run?"),
    "every-6h": ("/var/spool/cron/crontabs/deploy", "0 */6 * * * /home/deploy/.cache/u",
                 "2026-03-02T07:30:00", 4, "When will it next run?"),
    "workhours": ("/etc/cron.d/report-sync", "15 9-17 * * 1-5 root /usr/bin/report-sync",
                  "2026-03-06T17:20:00", 3, "It's Friday 17:20. When does it run next?"),
    "day-31": ("/etc/cron.d/monthly-clean", "0 0 31 * * root /usr/sbin/clean-mon",
               "2026-03-31T12:00:00", 4, "Is this a monthly job?"),
    "offset-step": ("/etc/cron.d/telemetry", "5-59/15 * * * * root /usr/bin/telemetry-push",
                    "2026-03-02T10:00:00", 5, "At which minutes past the hour does it run?"),
    "sunday-7": ("/etc/cron.d/weekly-a", "0 4 * * 7 root /usr/local/sbin/wk-a",
                 "2026-03-02T00:00:00", 2,
                 "A second file has `0 4 * * 0 root /usr/local/sbin/wk-b`. Do they run on "
                 "the same day?"),
    "every-20-window": ("/etc/cron.d/sync-window", "*/20 8-10 * * * root /usr/bin/sync-w",
                        "2026-03-02T07:00:00", 9,
                        "How many times a day does it run, and when is the last run?"),
    "leap-day": ("/etc/cron.d/archive", "0 0 29 2 * root /usr/local/bin/archive-all",
                 "2026-03-02T00:00:00", 2, "When will it next run?"),
    "names": ("/etc/cron.d/seasonal", "30 6 * jan,jul mon root /usr/local/bin/seasonal",
              "2026-03-02T00:00:00", 3, "When does it next run?"),
}


def _cron_case(cid: str, spec: tuple[str, str, str, int, str], L: dict[str, Any],
               rng: random.Random) -> IRCase:
    path, line, at, _, ask = spec
    r = L["cron"][cid]
    prompt = (f"Hunting for persistence, you find this line in `{path}` at {at.replace('T', ' ')} "
              f"UTC (the host runs on UTC):\n```\n{line}\n```\n{ask}")
    runs = [x.replace("T", " ")[:16] for x in r.get("next", [])]
    a = CRON_WHY[cid](runs, r)
    return IRCase(f"v3-ir-cron-{cid}", "cron", cid, prompt, a, {"next": r.get("next")},
                  "advanced" if cid in ("every-7", "dom-or-dow", "day-31", "names")
                  else "intermediate")


def _wd(ts: str) -> str:
    import datetime as _dt
    return _dt.datetime.strptime(ts, "%Y-%m-%d %H:%M").strftime("%a")


CRON_WHY: dict[str, Any] = {
    "every-7": lambda n, r: (
        "**No — every minute divisible by 7, within each hour.** `*/7` means minutes 0, 7, "
        "14 … 56, and the count restarts at the top of the hour. Next runs: "
        + ", ".join(f"`{x[11:]}`" for x in n) + " — the gap from :56 to :00 is 4 minutes, not "
        "7. Expect that rhythm, not a strict 7-minute period, when matching it to network "
        "or log activity."),
    "dom-or-dow": lambda n, r: (
        "**On the 1st of every month *and* on every Friday.** When both day-of-month and "
        "day-of-week are restricted, cron runs if *either* matches. Next runs: "
        + ", ".join(f"`{x[:10]}` ({_wd(x)})" for x in n) + ", all at 03:00."),
    "every-6h": lambda n, r: (
        f"**Next at `{n[0]}`**, then " + ", ".join(f"`{x[11:]}`" for x in n[1:])
        + ": `*/6` in the hour field means hours 0, 6, 12 and 18. The command lives in a "
          "hidden cache directory of the `deploy` user's home — note where the binary is, "
          "and that this is a user crontab, which `crontab -l -u deploy` shows."),
    "workhours": lambda n, r: (
        f"**Next on `{n[0]}` ({_wd(n[0])})** — at :15 past each hour from 09 to 17, Monday "
        f"to Friday, so after 17:15 on Friday nothing runs until Monday. The next three: "
        + ", ".join(f"`{x}`" for x in n) + "."),
    "day-31": lambda n, r: (
        "**No — it only runs in months that have a 31st.** Next runs: "
        + ", ".join(f"`{x[:10]}`" for x in n) + " — April, June, September and November are "
          "skipped. A job meant to run monthly would use day 1."),
    "offset-step": lambda n, r: (
        "**At :05, :20, :35 and :50.** `5-59/15` steps by 15 starting at 5. Next runs: "
        + ", ".join(f"`{x[11:]}`" for x in n) + "."),
    "sunday-7": lambda n, r: (
        f"**Yes — both run on Sunday.** In the day-of-week field 0 and 7 both mean Sunday; "
        f"this line next runs on `{n[0]}` ({_wd(n[0])}) and `{n[1]}`, and the `0` line on "
        f"`{r['other'][0].replace('T', ' ')[:16]}` — the same days. Two jobs at the same "
        "time from different files are worth comparing: one may have been added to look "
        "like the other."),
    "every-20-window": lambda n, r: (
        f"**{len(n)} times a day, the last at `{n[-1][11:]}`.** `*/20` gives minutes 0, 20 "
        "and 40, and `8-10` limits the hours to 08, 09 and 10 — so the window ends at 10:40, "
        "not 11:00. Today's runs: " + ", ".join(f"`{x[11:]}`" for x in n) + "."),
    "leap-day": lambda n, r: (
        f"**On `{n[0][:10]}` — almost two years away**, and then `{n[1][:10]}`: 29 February "
        "only exists in leap years. A \"dormant\" job like this does nothing on most days; "
        "list every cron entry's next run, not only its command."),
    "names": lambda n, r: (
        f"**Not until `{n[0]}` ({_wd(n[0])}).** Month and weekday fields accept names: "
        "`jan,jul` and `mon` mean Mondays in January and July only, so after this week's "
        "triage the job sits idle for months. Next runs: " + ", ".join(f"`{x}`" for x in n)
        + ". Schedules like this are easy to miss when you only check what ran recently."),
}


# ----------------------------------------------------------------------------------
# 3. timelines across time zones (zoneinfo + GNU date)
# ----------------------------------------------------------------------------------

#: id -> description, items
TZ_PLAN: dict[str, dict[str, Any]] = {
    "summer-winter": {"items": [("2026-01-15 09:30", "America/Chicago"),
                                ("2026-07-15 09:30", "America/Chicago")],
                      "ask": "The app server in Chicago logs local time. Convert both "
                             "entries to UTC."},
    "spring-gap": {"items": [("2026-03-08 02:30", "America/New_York")],
                   "ask": "A log written in New York local time has an entry at this time. "
                          "Convert it to UTC."},
    "fall-ambiguous": {"items": [("2026-11-01 01:30", "America/New_York")],
                       "ask": "A New York log line has this local time and no offset. Which "
                              "UTC instant is it?"},
    "elapsed-fall": {"items": [("2026-11-01 00:50", "America/New_York"),
                               ("2026-11-01 02:10", "America/New_York")],
                     "ask": "A VPN session started at the first local time and ended at the "
                            "second. How long did it last?"},
    "elapsed-spring": {"items": [("2026-03-08 01:50", "America/New_York"),
                                 ("2026-03-08 03:10", "America/New_York")],
                       "ask": "A badge-out and badge-in pair, in New York local time. How "
                              "much time passed?"},
    "merge-hosts": {"items": [("2026-02-10 09:12", "UTC"), ("2026-02-10 10:05", "Europe/Berlin"),
                              ("2026-02-10 14:20", "Asia/Kolkata")],
                    "labels": ["web proxy (UTC)", "file server (Berlin local)",
                               "VPN gateway (India local)"],
                    "ask": "Put the three events in order."},
    "iso-offsets": {"iso": ["2026-06-12T08:15:00-07:00", "2026-06-12T15:20:00Z",
                            "2026-06-12T17:10:00+02:00"],
                    "ask": "Three alerts from different systems. Which came first?"},
    "southern": {"items": [("2026-01-20 18:00", "Australia/Sydney"),
                           ("2026-07-20 18:00", "Australia/Sydney")],
                 "ask": "The Sydney office logs local time. Convert both to UTC."},
    "quarter-hour": {"items": [("2026-04-02 08:00", "Asia/Kathmandu")],
                     "ask": "A server in Kathmandu logged this local time. What is it in "
                            "UTC?"},
    "dst-mismatch": {"items": [("2026-03-20 12:00", "America/New_York"),
                               ("2026-03-20 12:00", "Europe/London")],
                     "ask": "Your team assumes London is always 5 hours ahead of New York. "
                            "Is it on 20 March 2026?"},
}


def _tz_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> IRCase:
    r = L["tz"][cid]
    if "iso" in p:
        body = "\n".join(p["iso"])
    elif "labels" in p:
        body = "\n".join(f"{lab}: {t}" for lab, (t, _) in zip(p["labels"], p["items"],
                                                               strict=True))
    else:
        body = "\n".join(f"{t} ({z})" for t, z in p["items"])
    prompt = f"```\n{body}\n```\n{p['ask']}"
    a = TZ_WHY[cid](r)
    return IRCase(f"v3-ir-tz-{cid}", "timeline", cid, prompt, a, r,
                  "advanced" if cid in ("spring-gap", "fall-ambiguous", "elapsed-fall",
                                        "elapsed-spring", "dst-mismatch") else "intermediate")


def _z(r: dict[str, Any], i: int, k: str = "utc") -> str:
    return str(r["items"][i][k])


TZ_WHY: dict[str, Any] = {
    "summer-winter": lambda r: (
        f"**`{_z(r, 0)}` and `{_z(r, 1)}`.** The same wall-clock time is 6 hours behind UTC "
        f"in January (CST, {r['items'][0]['offset']}) but 5 in July (CDT, "
        f"{r['items'][1]['offset']}). Never convert with one fixed offset for a zone that "
        "observes daylight saving time."),
    "spring-gap": lambda r: (
        "**It can't be converted: that local time never happened.** On 8 March 2026 New "
        "York clocks jumped from 02:00 to 03:00, so 02:30 doesn't exist. GNU `date` refuses "
        f"it (`{r['gnu']}`); Python's `zoneinfo` returns `{_z(r, 0)}` only because it "
        "applies the old offset by convention. Either the logger wasn't using New York "
        "time or its clock was wrong — find out before placing the event on a timeline."),
    "fall-ambiguous": lambda r: (
        "**Either of two instants, an hour apart.** On 1 November 2026 New York clocks fell "
        "back from 02:00 to 01:00, so 01:30 happened twice: "
        f"`{r['items'][0]['fold0']}` (EDT, first pass) and `{r['items'][0]['fold1']}` (EST, "
        f"second). GNU `date` silently picks the first (`{r['gnu']}`). Without an offset "
        "the line is ambiguous; order it by neighbouring events or sequence numbers."),
    "elapsed-fall": lambda r: (
        f"**{r['elapsed']}, not 1 h 20 min.** In UTC the session ran from `{_z(r, 0)}` to "
        f"`{_z(r, 1)}`: the clocks fell back an hour in between, so the wall-clock "
        "difference understates the real duration. Subtract instants, not local times."),
    "elapsed-spring": lambda r: (
        f"**{r['elapsed']}, not 1 h 20 min.** In UTC: `{_z(r, 0)}` to `{_z(r, 1)}` — the "
        "clocks sprang forward from 02:00 to 03:00 in between."),
    "merge-hosts": lambda r: (
        "**" + " → ".join(f"{x['label']} at `{x['utc']}`" for x in
                          sorted(r["items"], key=lambda x: x["utc"])) + "**. "
        "Normalise every source to UTC first: Berlin is UTC+1 in February and India is "
        "UTC+5:30, so the \"14:20\" event is actually the earliest of the three."),
    "iso-offsets": lambda r: (
        "**" + " → ".join(f"`{x['src']}` (`{x['utc']}`)" for x in
                          sorted(r["items"], key=lambda x: x["utc"])) + "**. The offset "
        "is part of the timestamp: subtract it to get UTC, then compare."),
    "southern": lambda r: (
        f"**`{_z(r, 0)}` and `{_z(r, 1)}`.** Sydney is on daylight time in the southern "
        f"summer — UTC{r['items'][0]['offset']} in January but UTC{r['items'][1]['offset']} "
        "in July — the opposite of the northern hemisphere."),
    "quarter-hour": lambda r: (
        f"**`{_z(r, 0)}`.** Nepal is UTC{r['items'][0]['offset']}: offsets are not always "
        "whole hours (India is +05:30 too). Use the tz database, not arithmetic on hours."),
    "dst-mismatch": lambda r: (
        f"**No — only {r['diff']} hours.** On 20 March 2026 New York is already on daylight "
        f"time (UTC{r['items'][0]['offset']}) but London isn't yet "
        f"(UTC{r['items'][1]['offset']}): the US changes on the second Sunday of March, the "
        "UK on the last. For a few weeks each spring (and a week in autumn) the usual gap "
        "is wrong — another reason to keep timelines in UTC."),
}


# ----------------------------------------------------------------------------------
# 4. login records (wtmp/btmp → last / lastb)
# ----------------------------------------------------------------------------------

def _ut(typ: int, pid: int, line_id: str, user: str, line: str, host: str, ip: str,
        ts: str) -> str:
    return (f"[{typ}] [{pid:05d}] [{line_id:<4}] [{user:<8}] [{line:<12}] [{host:<20}] "
            f"[{ip:<15}] [{ts},000000+00:00]")


BOOT = "6.8.0-48-generic"
NOADDR = "0.0.0.0"  # nosec B104 - wtmp's empty-address field, not a socket bind
WTMP_PLAN: dict[str, dict[str, Any]] = {
    "session": {"wtmp": [_ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR, "2026-03-02T07:58:11"),
                         _ut(7, 1201, "ts/0", "alice", "pts/0", "10.20.0.15", "10.20.0.15",
                             "2026-03-02T08:14:02"),
                         _ut(8, 1201, "ts/0", "", "pts/0", "", NOADDR, "2026-03-02T09:41:37")],
                "ask": "When was alice logged in, and for how long?"},
    "crash": {"wtmp": [_ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR, "2026-03-02T07:58:11"),
                       _ut(7, 1377, "ts/1", "deploy", "pts/1", "203.0.113.40", "203.0.113.40",
                           "2026-03-02T23:02:19"),
                       _ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR, "2026-03-03T03:10:44")],
              "ask": "What does `crash` mean for the deploy session, and why do both boots "
                     "say `still running`?"},
    "gone": {"wtmp": [_ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR, "2026-03-03T03:10:44"),
                      _ut(7, 988, "ts/0", "bob", "pts/0", "10.20.0.22", "10.20.0.22",
                          "2026-03-03T08:30:00")],
             "ask": "This wtmp was copied off the server and read on your analysis "
                    "workstation. Is bob still logged in on the server?"},
    "fail-then-success": {
        "btmp": [_ut(6, 3101, "", "admin", "ssh:notty", "203.0.113.77", "203.0.113.77",
                     "2026-03-04T01:12:03"),
                 _ut(6, 3102, "", "oracle", "ssh:notty", "203.0.113.77", "203.0.113.77",
                     "2026-03-04T01:12:09"),
                 _ut(6, 3104, "", "deploy", "ssh:notty", "203.0.113.77", "203.0.113.77",
                     "2026-03-04T01:12:15")],
        "wtmp": [_ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR, "2026-03-03T03:10:44"),
                 _ut(7, 3110, "ts/2", "deploy", "pts/2", "203.0.113.77", "203.0.113.77",
                     "2026-03-04T01:12:31"),
                 _ut(8, 3110, "ts/2", "", "pts/2", "", NOADDR, "2026-03-04T01:19:02")],
        "ask": "Read both outputs together. What happened?"},
    "clean-shutdown": {"wtmp": [_ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR,
                                    "2026-03-05T06:00:02"),
                                _ut(1, 0, "~~", "shutdown", "~~", BOOT, NOADDR,
                                    "2026-03-05T18:30:45"),
                                _ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR,
                                    "2026-03-05T18:31:20")],
                       "flags": ["-x"],
                       "ask": "How long was the system up the first time, and how did it "
                              "go down?"},
    "tz-display": {"wtmp": [_ut(2, 0, "~~", "reboot", "~", BOOT, NOADDR, "2026-03-02T07:58:11"),
                            _ut(7, 1201, "ts/0", "alice", "pts/0", "10.20.0.15", "10.20.0.15",
                                "2026-03-02T08:14:02"),
                            _ut(8, 1201, "ts/0", "", "pts/0", "", NOADDR,
                                "2026-03-02T09:41:37")],
                   "tz": "America/Los_Angeles",
                   "ask": "A colleague on the US west coast ran `last` on a copy of the "
                          "wtmp file and reported alice logged in at 00:14. Another analyst "
                          "says 08:14. Who is right?"},
}


def _wtmp_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> IRCase:
    r = L["wtmp"][cid]
    shown = []
    if "btmp" in p:
        shown.append("$ lastb -f btmp -F -w -i\n" + "\n".join(r["lastb"]))
    tzpre = f"TZ={p['tz']} " if p.get("tz") else ""
    flags = " ".join(["-F", "-w", "-i"] + p.get("flags", []))
    shown.append(f"$ {tzpre}last -f wtmp {flags}\n" + "\n".join(r["last"]))
    prompt = ("From a server's login records:\n```\n" + "\n\n".join(shown) + "\n```\n"
              + p["ask"])
    a = WTMP_WHY[cid](r)
    return IRCase(f"v3-ir-wtmp-{cid}", "logins", cid, prompt, a, {"last": r["last"]},
                  "advanced" if cid in ("crash", "gone", "tz-display") else "intermediate")


WTMP_WHY: dict[str, Any] = {
    "session": lambda r: (
        "**From 08:14:02 to 09:41:37 on 2 March 2026, 1 h 27 min**, from 10.20.0.15 on "
        "pts/0. `last` pairs each login record with the matching logout on the same "
        "terminal; the `(01:27)` is the difference. Times are shown in "
        "the time zone of whoever ran `last`; this output doesn't say which."),
    "crash": lambda r: (
        "**`crash` means the system went down while the session was open:** no logout was "
        "recorded for deploy's pts/1 before the next boot, so `last` ends the session at "
        "that reboot — the `(04:08)` is login to reboot. Both boots show `still running` "
        "because there is no shutdown record at all: the machine never shut down cleanly. "
        "Look for why it went down at 03:10 (kernel log, power, a deliberate reset)."),
    "gone": lambda r: (
        "**This output can't tell you.** There is no logout record for bob's session, and "
        "`gone - no logout` is util-linux `last` deciding the session isn't live — on the "
        "machine running `last`. It calls a session gone if its record is older than *this "
        "machine's* last boot, if the user name doesn't exist in this machine's passwd, or "
        "if `/proc/PID/loginuid` (or the terminal's owner) doesn't match the user. On a "
        "copied wtmp every open session reads `gone - no logout`, and `last` never prints "
        "an end time for it. Check the server itself (`who`, `ss -tnp`) and sshd's log for "
        "when, or whether, the session ended."),
    "fail-then-success": lambda r: (
        "**Failed SSH logins for `admin`, `oracle` and `deploy` from 203.0.113.77, then a "
        "successful `deploy` login from the same address 16 seconds later** (01:12:31, "
        "6 min 31 s session). That fits someone trying accounts until one let them in, but "
        "`last` and `lastb` don't record how a login was authenticated: it could have been "
        "a guessed password or an SSH key. Look in sshd's log at 01:12:31 for `Accepted "
        "password` or `Accepted publickey`, ask `deploy`'s owner whether it was them, and "
        "review what the session did. Until that's settled, treat the account as possibly "
        "compromised."),
    "clean-shutdown": lambda r: (
        "**Up from 06:00 to 18:30 (12 h 30 min), then shut down cleanly.** With `-x`, "
        "`last` also shows shutdown and runlevel records: the `shutdown system down` line "
        "marks an orderly shutdown, and the next `reboot` record follows 35 seconds "
        "later. Compare with a crash, where no shutdown record exists."),
    "tz-display": lambda r: (
        f"**Both — it is the same login.** wtmp stores UTC timestamps; `last` displays "
        f"them in the time zone of whoever runs it. With `TZ=America/Los_Angeles` it shows "
        f"`{r['local_login']}`; in UTC it is `{r['utc_login']}`. Say which zone you used, "
        "or run `TZ=UTC last` before sharing times."),
}


# ----------------------------------------------------------------------------------
# 5. DKIM (dkimpy)
# ----------------------------------------------------------------------------------

DKIM_PLAN: dict[str, dict[str, Any]] = {
    "valid": {"change": None, "checked": True, "ask": "What does that pass prove?"},
    "body-edited": {"change": ("body", "Your payslip is attached.",
                               "Your payslip is at https://payroll-portal.example/v/8812"),
                    "ask": "The body differs from what the sender wrote. Does DKIM verify?"},
    "subject-edited": {"change": ("header", "Subject: March payslip",
                                  "Subject: URGENT: March payslip"),
                       "ask": "Only the Subject differs from the sent copy. Does DKIM "
                              "verify?"},
    "replyto-added": {"change": ("add", "Reply-To: payroll-desk@freemail.example"),
                      "ask": "A `Reply-To:` header appeared that the sender didn't write. "
                             "Does DKIM catch it?"},
    "relaxed-ws": {"change": ("body", "Regards,", "Regards,   "),
                   "ask": "A relay added trailing spaces to one line. Does DKIM verify?"},
    "simple-ws": {"change": ("body", "Regards,", "Regards,   "), "canon": "simple/simple",
                  "ask": "A relay added trailing spaces to one line. Does DKIM verify?"},
    "length-tag": {"change": ("append", "\r\nP.S. Update your bank details at "
                                        "https://payroll-portal.example/bank\r\n"),
                   "length": True,
                   "ask": "Text was appended after the signature was made. Does DKIM "
                          "verify?"},
    "no-key": {"change": None, "selector": "old2019",
               "ask": "Does DKIM verify? The DNS lookup for the key returns nothing."},
    "other-domain": {"change": None, "domain": "bulkmail.example",
                     "ask": "DKIM verifies. Does that authenticate the From address?"},
}

DKIM_FROM = "Payroll <payroll@corp.example>"
DKIM_BASE = ("From: Payroll <payroll@corp.example>\r\nTo: dana@corp.example\r\n"
             "Subject: March payslip\r\nDate: Mon, 02 Mar 2026 09:00:00 +0000\r\n"
             "Message-ID: <20260302090000.4411@corp.example>\r\n\r\n"
             "Hello Dana,\r\n\r\nYour payslip is attached.\r\n\r\nRegards,\r\nPayroll\r\n")
DKIM_SIGNED = ["from", "to", "subject", "date", "message-id"]


def _dkim_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> IRCase:
    r = L["dkim"][cid]
    # A signature header alone proves nothing, so the prompt states what was verified.
    given = ""
    if p.get("checked"):
        given = "The mail gateway checked it against the key published in DNS: `dkim=pass`.\n"
    if p.get("change"):
        if r["original"] != "pass":
            raise ValueError(f"{cid}: the unchanged message doesn't verify")
        given = ("The sender's copy, with this same signature, verifies (`dkim=pass`). Compared "
                 f"with it, {_change_text(p)}.\n")
    prompt = (f"An email claiming to be from `{DKIM_FROM}` carries:\n```\n{r['sig_display']}\n"
              f"```\n" + given + p["ask"])
    a = DKIM_WHY[cid](r)
    return IRCase(f"v3-ir-dkim-{cid}", "dkim", cid, prompt, a,
                  {"result": r["result"], "reason": r.get("reason")},
                  "advanced" if cid in ("replyto-added", "length-tag", "other-domain",
                                        "simple-ws") else "intermediate")


def _change_text(p: dict[str, Any]) -> str:
    c = p["change"]
    if c[0] == "body":
        return f"the body line `{c[1]}` now reads `{c[2]}`"
    if c[0] == "header":
        return f"`{c[1]}` now reads `{c[2]}`"
    if c[0] == "add":
        return f"a new header `{c[1]}` was added"
    return f"this text was appended to the body: `{c[1].strip()}`"


DKIM_WHY: dict[str, Any] = {
    "valid": lambda r: (
        f"**That it was signed with `{r['d']}`'s key, and that the signed parts haven't "
        f"changed since.** The signature covers the headers in `h=` and a hash of the body "
        f"(`bh=`), and `d={r['d']}` matches the From domain. It doesn't prove that the "
        "content is honest or that the sender's account wasn't misused. The evidence is the "
        "gateway's check, not the header: anyone can put a `DKIM-Signature` header in a "
        "message, and only verifying it against the published key shows a pass."),
    "body-edited": lambda r: (
        f"**No — DKIM fails: {r['reason']}.** The body hash in `bh=` no longer matches, so "
        "the body was changed after signing — here a payslip notice became a link. The "
        "sender's copy still verifies, so trust that one, not this message."),
    "subject-edited": lambda r: (
        f"**No — DKIM fails ({r['reason']}).** `Subject` is listed in `h=`, so any change "
        "to it breaks the signature, even though the body is untouched."),
    "replyto-added": lambda r: (
        f"**No — DKIM still passes.** Only headers listed in `h=` "
        f"(`{r['h']}`) are signed; `Reply-To` isn't, so adding one changes nothing DKIM "
        "checks. Replies would go to `payroll-desk@freemail.example`. Read the unsigned "
        "headers yourself; signers that want protection list headers like Reply-To in `h=` "
        "(or list them twice to block additions)."),
    "relaxed-ws": lambda r: (
        "**Yes.** With `c=relaxed/relaxed`, trailing whitespace and runs of spaces are "
        "normalised before hashing, so this harmless relay change doesn't break the "
        "signature."),
    "simple-ws": lambda r: (
        f"**No — {r['reason']}.** With `c=simple/simple` the body is hashed byte for byte "
        "(except trailing empty lines), so three added spaces break it. A DKIM failure "
        "can be a relay, not an attacker — check the canonicalization before concluding "
        "tampering."),
    "length-tag": lambda r: (
        f"**Yes — DKIM passes, because of `l={r['l']}`.** The `l=` tag limits the body "
        "hash to the first "
        f"{r['l']} bytes; anything appended afterwards is not covered. The appended "
        "\"update your bank details\" paragraph was never signed. Treat content beyond `l=` "
        "as unauthenticated (most signers no longer use `l=` for this reason)."),
    "no-key": lambda r: (
        f"**No — it can't be verified: {r['reason']}.** The verifier looks up "
        f"`{r['s']}._domainkey.{r['d']}`; without a public key there is nothing to check "
        "against. Retired selectors, typos and forged signatures all look like this — "
        "a missing key is never a pass."),
    "other-domain": lambda r: (
        f"**No.** The valid signature is from `d={r['d']}`, while the From address is "
        "`corp.example`. DKIM proves only that `bulkmail.example` signed it; DMARC requires "
        "the signing domain to *align* with the From domain, and `bulkmail.example` doesn't. "
        "Without an aligned signature (or aligned SPF), the From address is unauthenticated."),
}


# ----------------------------------------------------------------------------------
# 6. package verification (dpkg --verify)
# ----------------------------------------------------------------------------------

DPKG_PLAN: dict[str, dict[str, Any]] = {
    "binary-changed": {"ops": ["write:/usr/sbin/cron:binary-trojan"],
                       "ask": "What does the output mean?"},
    "conffile-changed": {"ops": ["write:/etc/default/cron:EXTRA_OPTS=\"-L 15\""],
                         "ask": "Is this a sign of tampering?"},
    "missing": {"ops": ["rm:/usr/sbin/cron"], "ask": "What does `missing` tell you?"},
    "extra-file": {"ops": ["add:/usr/sbin/crond-helper:dropped"],
                   "ask": "The output is empty. Does that mean nothing in this package's "
                          "directories was planted?"},
    "suid-added": {"ops": ["chmod:/usr/sbin/cron:4755"],
                   "ask": "Someone ran `chmod 4755 /usr/sbin/cron`. Does dpkg notice?"},
    "md5sums-rewritten": {"ops": ["write:/usr/sbin/cron:binary-trojan", "rehash:/usr/sbin/cron"],
                          "ask": "The binary was replaced, yet the output is empty. How?"},
}


def _dpkg_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> IRCase:
    r = L["dpkg"][cid]
    out = "\n".join(r["output"]) or "(no output)"
    prompt = (f"`dpkg --verify cron` on a server you are triaging prints:\n```\n{out}\n```\n"
              + p["ask"])
    a = DPKG_WHY[cid](r)
    return IRCase(f"v3-ir-dpkg-{cid}", "package", cid, prompt, a, {"output": r["output"]},
                  "advanced" if cid in ("extra-file", "suid-added", "md5sums-rewritten")
                  else "intermediate")


DPKG_WHY: dict[str, Any] = {
    "binary-changed": lambda r: (
        f"**`/usr/sbin/cron` no longer matches the package.** `{r['output'][0].split()[0]}` "
        "is an rpm-style verify string: the `5` in the third column is a failed MD5 "
        "checksum, and `?` means that attribute wasn't checked. No `c`, so it isn't a "
        "configuration file — a changed system binary has no innocent explanation short of "
        "a manual rebuild. Copy and hash it, and compare with the binary from a fresh "
        "download of the same package version."),
    "conffile-changed": lambda r: (
        "**Not by itself.** The `c` marks a configuration file, and conffiles are *meant* "
        "to be edited by administrators; the `5` only says the content differs from the "
        "packaged default. Compare the file with the package's default copy, read what "
        "changed and decide whether it is legitimate — that is the evidence, not the "
        "flag."),
    "missing": lambda r: (
        "**The packaged file is gone.** dpkg expected `/usr/sbin/cron` and found nothing; "
        "a deleted daemon binary, unlike a modified one, can also be a botched upgrade. "
        "Check the package manager's logs (`/var/log/dpkg.log`) before assuming either."),
    "extra-file": lambda r: (
        "**No.** `dpkg --verify` only checks files the package installed. A file planted "
        "next to them isn't in the package's file list, so dpkg never looks at it, and an "
        "empty result says nothing about it either way. Find unowned files separately — "
        "`dpkg -S <path>` says \"no path found\" for a file no package owns."),
    "suid-added": lambda r: (
        "**No — the output is empty.** dpkg's verify only checks MD5 checksums (all those "
        "`?` columns are attributes it doesn't verify), so new permissions, a SUID bit or a "
        "changed owner go unreported. Look for SUID files directly, with no time filter — "
        "`find / -xdev -type f -perm -4000` — and compare the list with a known-good host. "
        "Don't narrow it with `-newer`: that compares modification time, and `chmod` changes "
        "only the status-change time (ctime), so a binary older than the reference file "
        "drops out. `-cnewer` is the ctime version, if you need one."),
    "md5sums-rewritten": lambda r: (
        "**Most likely the reference checksums were changed to match.** dpkg compares "
        "files with `/var/lib/dpkg/info/cron.md5sums` — a file on the same disk — so if the "
        "binary really was replaced and verify is still silent, its line in that list "
        "probably was rewritten too: whoever could replace `/usr/sbin/cron` as root could "
        "do that. (A rootkit hiding the change from tools on the host would look the same.) "
        "Either way, a host you don't trust can't vouch for itself: verify against "
        "checksums from outside it — the package downloaded again, or a known-good copy of "
        "the database."),
}


# ----------------------------------------------------------------------------------

def generate(ledger: dict[str, Any]) -> list[IRCase]:
    cases: list[IRCase] = []
    for cid in PROC_ASK:
        cases.append(_proc_case(cid, ledger, random.Random(f"ir-proc-{cid}")))
    for cid, spec in CRON_PLAN.items():
        cases.append(_cron_case(cid, spec, ledger, random.Random(f"ir-cron-{cid}")))
    for cid, p in TZ_PLAN.items():
        cases.append(_tz_case(cid, p, ledger, random.Random(f"ir-tz-{cid}")))
    for cid, p in WTMP_PLAN.items():
        cases.append(_wtmp_case(cid, p, ledger, random.Random(f"ir-wtmp-{cid}")))
    for cid, p in DKIM_PLAN.items():
        cases.append(_dkim_case(cid, p, ledger, random.Random(f"ir-dkim-{cid}")))
    for cid, p in DPKG_PLAN.items():
        cases.append(_dpkg_case(cid, p, ledger, random.Random(f"ir-dpkg-{cid}")))
    return cases
