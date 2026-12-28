"""The sft_v0.3 log-analysis family: real formats, answers that match their logs, and no
overlap with what the benchmarks test.

The checks here re-parse each rendered log with regexes written independently of the
generator, recompute the facts, and compare them with the answer text.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest

from gemma_cyber.data import log_scenarios as ls
from gemma_cyber.data.builder_v3 import build_sft_v3
from gemma_cyber.knowledge.attack_index import load_attack_index

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def cases() -> list[ls.LogCase]:
    return ls.generate(ls.load_log_ledger(), load_attack_index())


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ls.load_log_ledger()


# -- independent line grammars (from the formats in OpenSSH, sudo, nginx sources) ------

SYSLOG = r"(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) (?P<host>\S+) "
SSHD = re.compile(SYSLOG + r"sshd\[\d+\]: (?P<res>Accepted|Failed) (?P<method>password|publickey) "
                  r"for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+ ssh2"
                  r"(?:: (?P<ktype>ED25519) (?P<fp>SHA256:[A-Za-z0-9+/]{43}))?$")
SUDO = re.compile(SYSLOG + r"sudo: (?P<user>\S+) : (?:(?P<reason>user NOT in sudoers|\d+ incorrect "
                  r"password attempts?) ; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=root ; "
                  r"COMMAND=(?P<cmd>.+)$")
NGINX = re.compile(r'^(?P<ip>[\d.]+) - - \[(?P<day>\d\d)/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):'
                   r'(?P<time>\d\d:\d\d:\d\d) \+0000\] "(?P<method>GET|POST) (?P<path>\S+) HTTP/1\.1" '
                   r'(?P<status>\d{3}) (?P<size>\d+) "-" "(?P<ua>[^"]+)"$')
WIN = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT(?P<time>\d\d:\d\d:\d\d)Z) (?P<computer>\S+) "
                 r"EventID=(?P<eid>\d{4}) (?P<kv>.+)$")

#: NTSTATUS meanings as Microsoft documents them for 4625 — a second source, cross-checked
#: against the Wine-derived ledger below.
NTSTATUS = {"0xC000006D": "STATUS_LOGON_FAILURE", "0xC000006A": "STATUS_WRONG_PASSWORD",
            "0xC0000064": "STATUS_NO_SUCH_USER", "0xC0000234": "STATUS_ACCOUNT_LOCKED_OUT",
            "0xC0000072": "STATUS_ACCOUNT_DISABLED", "0xC000006E": "STATUS_ACCOUNT_RESTRICTION"}


def _kv(s: str) -> dict[str, str]:
    return dict(pair.split("=", 1) for pair in s.split(" "))


def _parse(case: ls.LogCase) -> list[dict]:
    grammar = {"sshd": SSHD, "sudo": SUDO, "nginx": NGINX, "windows": WIN}[case.source]
    out = []
    for line in case.lines:
        m = grammar.match(line)
        assert m, f"{case.id}: line does not match the {case.source} format: {line}"
        d = m.groupdict()
        if case.source == "windows":
            d.update(_kv(d.pop("kv")))
        out.append(d)
    return out


# -- the ledger ------------------------------------------------------------------------

def test_ledger_checks_pass_and_name_their_sources(ledger: dict) -> None:
    assert ledger["checks"] and all(ledger["checks"].values())
    for src in ledger["sources"].values():
        assert src["url"].startswith("https://raw.githubusercontent.com/") and len(src["sha256"]) == 64
    assert ledger["logon_types"]["Interactive"] == 2 and ledger["logon_types"]["Network"] == 3
    for code, name in NTSTATUS.items():
        assert ledger["ntstatus"][name] == code, name


def test_every_line_has_the_real_format(cases: list[ls.LogCase], ledger: dict) -> None:
    for c in cases:
        for d in _parse(c):
            if c.source == "windows":
                fields = set(d) - {"ts", "time", "computer", "eid"}
                known = set(ledger["windows_events"][d["eid"]]["fields"])
                assert fields <= known, (c.id, fields - known)


# -- answers agree with their logs -----------------------------------------------------

def test_ssh_answers_match_the_log(cases: list[ls.LogCase]) -> None:
    for c in (c for c in cases if c.source == "sshd"):
        ev = _parse(c)
        fails = [e for e in ev if e["res"] == "Failed"]
        acc = [e for e in ev if e["res"] == "Accepted"]
        if c.kind == "ssh-distributed":
            n_src = len({e["ip"] for e in fails})
            assert f"{len(fails)} failed password attempts from {n_src} different" in c.answer, c.id
            if acc:
                assert f"Accepted password for {acc[0]['user']} from {acc[0]['ip']}" in c.answer
                assert acc[0]["ip"] in {e["ip"] for e in fails}, c.id
            else:
                assert "no `Accepted` line" in c.answer, c.id
        elif c.kind in ("ssh-guessed", "ssh-other-source", "ssh-typo"):
            assert len(acc) == 1, c.id
            fail_ips = {e["ip"] for e in fails}
            assert acc[0]["ip"] in c.answer and all(ip in c.answer for ip in fail_ips), c.id
            if acc[0]["ip"] not in fail_ips:
                assert f"not from {next(iter(fail_ips))}" in c.answer, c.id
            if c.kind != "ssh-typo":
                assert f"{len(fails)} fail" in c.answer, c.id
        else:  # key-based logins
            on_file = re.search(r"ED25519 (SHA256:\S+)\.$", c.context)
            assert on_file and ev[0]["fp"] == on_file.group(1), c.id
            changed = ev[-1]["fp"] != on_file.group(1)
            assert ("is not the one on file" in c.answer) == changed, c.id
            assert ev[-1]["fp"] in c.answer, c.id


def test_sudo_answers_match_the_log(cases: list[ls.LogCase]) -> None:
    for c in (c for c in cases if c.source == "sudo"):
        ev = _parse(c)
        denied = [e for e in ev if e["reason"] == "user NOT in sudoers"]
        if c.kind == "sudo-not-in-sudoers":
            assert f"tried {len(denied)} command" in c.answer, c.id
            assert all(f"`{e['cmd']}`" in c.answer for e in denied), c.id
        elif c.kind == "sudo-bad-password":
            bad = [e for e in ev if e["reason"] and "incorrect" in e["reason"]]
            ran = [e for e in ev if e["reason"] is None and e["user"] == bad[0]["user"]]
            assert len(ran) == 1 and ran[0]["cmd"] == bad[0]["cmd"], c.id
            if len(bad) > 1:
                assert f"{len(bad) * 3} wrong passwords" in c.answer, c.id
        else:  # sessions: the flagged commands are exactly the ones run from /tmp
            staged = [e["cmd"] for e in ev if e["pwd"] == "/tmp"]
            section = c.answer.split("**Routine entries:**")[0]
            assert all(f"`{cmd}`" in section for cmd in staged), c.id
            assert bool(staged) == ("Suspicious entries" in c.answer), c.id
            if staged:  # a benign session has no suspicious section to keep clean
                routine = [e["cmd"] for e in ev if e["pwd"] != "/tmp"]
                assert not any(f"`{cmd}`" in section for cmd in routine), c.id


def test_web_answers_match_the_log(cases: list[ls.LogCase], ledger: dict) -> None:
    for c in (c for c in cases if c.source == "nginx"):
        ev = _parse(c)
        if c.kind == "web-sqlmap":
            assert {e["ua"] for e in ev} == {ledger["user_agents"]["sqlmap"]}, c.id
            base = ev[0]
            assert f"{len(ev)} requests" in c.answer, c.id
            quote = next(e for e in ev if e["path"].endswith("%27"))
            assert (f"returned {quote['status']} while the baseline" in c.answer) == \
                ((quote["status"], quote["size"]) != (base["status"], base["size"])), c.id
        elif c.kind == "web-hydra":
            assert {e["ua"] for e in ev} == {ledger["user_agents"]["hydra_http_form"]}, c.id
            assert f"{len(ev)} " in c.answer, c.id
            assert ("got 302" in c.answer) == any(e["status"] == "302" for e in ev), c.id
        else:
            ok = [e["ip"] for e in ev if e["status"] == "200"]
            assert len({e["ip"] for e in ev}) == len(ev), c.id  # one attempt per address
            assert all(ip in c.answer for ip in ok), c.id
            others = [e["ip"] for e in ev if e["status"] != "200"]
            assert not any(ip in c.answer for ip in others), c.id
            if not ok:
                assert f"none — all {len(ev)} attempts got 401" in c.answer, c.id


def test_windows_answers_match_the_log(cases: list[ls.LogCase]) -> None:
    for c in (c for c in cases if c.source == "windows"):
        ev = _parse(c)
        if c.kind.startswith("win-4625"):
            for code in {e["Status"] for e in ev} | {e["SubStatus"] for e in ev}:
                if code in ("0x0", "0xC000006D"):
                    continue
                assert f"{code}" in c.answer and NTSTATUS[code] in c.answer, (c.id, code)
            if c.kind == "win-4625-other-host":
                assert ev[0]["WorkstationName"] in c.answer and "LogonType=3" in c.answer
        elif c.kind.startswith("win-4740"):
            callers = sorted({e["TargetDomainName"] for e in ev})
            assert all(x in c.answer for x in callers), c.id
            assert "`TargetDomainName`" in c.answer, c.id
        elif c.kind.startswith("win-localadmin"):
            created = {e["TargetSid"]: e["TargetUserName"] for e in ev if e["eid"] == "4720"}
            added = next(e for e in ev if e["eid"] == "4732")
            assert added["MemberName"] == "-", c.id
            assert f"the SID of `{created[added['MemberSid']]}`" in c.answer, c.id
        else:  # 4648
            servers = [e["TargetServerName"] for e in ev]
            assert all(s in c.answer for s in servers), c.id
            assert f"(`{ev[0]['TargetUserName']}`" in c.answer, c.id


# -- distance from the benchmarks ------------------------------------------------------

def test_no_benchmark_address_or_name_is_reused(cases: list[ls.LogCase]) -> None:
    bench = ls.benchmark_text()
    bench_ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", bench))
    for c in cases:
        ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", c.prompt + c.answer))
        assert not ips & bench_ips, (c.id, ips & bench_ips)
    for name in ls.PEOPLE + ls.LINUX_HOSTS + ls.WIN_WS + ls.WIN_SRV + ls.WIN_DC + ls.WIN_PROXIED:
        assert not re.search(rf"\b{re.escape(name)}\b", bench, re.IGNORECASE), name


def test_reserved_benchmark_findings_are_not_taught(cases: list[ls.LogCase]) -> None:
    """The findings in RESERVED_FINDINGS have no scenario: no invalid-user SSH guessing,
    no many-users-from-one-source 4625 burst, no 4624/4672, Kerberoasting, traversal,
    forced browsing, Office child shells, log injection or SUID/NOPASSWD escalation."""
    banned = [r"invalid user", r"EventID=(4624|4672|4769|4768)", r"\.\./", r"/etc/passwd\b",
              r"winword|excel\.exe|outlook\.exe", r"regsvr32|scrobj", r"NOPASSWD",
              r"chmod [0-7]?4[0-7]{3}|chmod u\+s", r"/wp-admin|/phpmyadmin|/\.git/"]
    for c in cases:
        for pat in banned:
            assert not re.search(pat, c.prompt, re.IGNORECASE), (c.id, pat)
        if c.kind.startswith("win-4625"):
            assert len({e["TargetUserName"] for e in _parse(c)}) == 1, c.id
    assert len(ls.RESERVED_FINDINGS) >= 9


# -- the family in the dataset ---------------------------------------------------------

def test_family_in_build_and_within_target() -> None:
    items = [i for i in build_sft_v3().items if i.id.startswith("v3-log-")]
    assert items and all(i.metadata.task_type == "log_analysis" for i in items)
    assert all(i.metadata.requires_evidence for i in items)
    kinds = Counter(i.metadata.tags[2] for i in items)
    assert len(kinds) >= 20 and max(kinds.values()) <= 12
    report = json.loads((ROOT / "data/training/sft_v0.3.report.json").read_text())
    fam = report["mixture"]["log_analysis"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


def test_both_outcomes_are_represented(cases: list[ls.LogCase]) -> None:
    """Calibration: some scenarios are benign or unproven, not every log is an attack."""
    benign = [c for c in cases if "**ATT&CK:** none" in c.answer]
    assert 0.25 <= len(benign) / len(cases) <= 0.6, len(benign)
    # and a quarter or more spell out what the log cannot tell you
    assert sum("does not show" in c.answer for c in cases) / len(cases) >= 0.25


# -- durations and claims match the lines shown -------------------------------------------

def _secs(d: dict) -> int:
    h, m, s = (int(x) for x in d["time"].split(":"))
    return h * 3600 + m * 60 + s


def test_stated_spans_match_the_displayed_timestamps(cases: list[ls.LogCase]) -> None:
    """A duration in an answer is re-measured from the first to the last line shown."""
    seen = 0
    for c in cases:
        m = re.search(r"(\d+) servers in (\d+) seconds|in (?:about|roughly) (\d+) seconds", c.answer)
        if not m:
            continue
        ev = _parse(c)
        shown = _secs(ev[-1]) - _secs(ev[0])
        stated = int(next(g for g in m.groups()[1:] if g))
        if c.source == "nginx":
            # nginx truncates both stamps to whole seconds and the answer truncates the real
            # span, so a correct figure is the displayed span or one less — never more.
            assert shown - 1 <= stated <= shown, (c.id, stated, shown)
        else:
            assert stated == shown, (c.id, stated, shown)
        seen += 1
    assert seen >= 6


def test_4648_answers_report_attempts_not_logons(cases: list[ls.LogCase]) -> None:
    rows = [c for c in cases if c.kind.startswith("win-4648")]
    assert rows
    for c in rows:
        assert "4624" in c.answer and "4625" in c.answer, c.id
        assert "holds another person's" not in c.answer and "act as their own admin" not in c.answer, c.id
        if c.kind == "win-4648-own-admin":
            assert all(e["TargetServerName"] == "localhost" for e in _parse(c)), c.id


def test_distributed_logins_are_a_lead_not_a_finding(cases: list[ls.LogCase]) -> None:
    rows = [c for c in cases if c.kind == "web-distributed-login"]
    assert rows
    for c in rows:
        a = c.answer
        assert "made to look like separate users" not in a and "Real users don't arrive" not in a, c.id
        assert re.search(r"can't tell them apart|a lead, not a finding|doesn't prove one", a), c.id
        assert "if the usernames confirm an attack" in a, c.id
