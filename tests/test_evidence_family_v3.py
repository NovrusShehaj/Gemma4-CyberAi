"""The sft_v0.3 insufficient-evidence family: each verdict re-derived from its evidence.

Every case asks whether some evidence can answer a question. These tests recompute the
verdict independently — field lists against the verified formats, heartbeat gaps from the
parsed cron times, statistics with the `statistics` module, scan coverage from nmap's own
list of scanned ports — and check the answer says the same.
"""

from __future__ import annotations

import datetime as dt
import re
import statistics

import pytest

from gemma_cyber.data import evidence_scenarios as es
from gemma_cyber.data import log_scenarios as ls
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return es.load_evidence_ledger()


@pytest.fixture(scope="module")
def log_ledger() -> dict:
    return ls.load_log_ledger()


@pytest.fixture(scope="module")
def cases(log_ledger: dict, ledger: dict) -> list[es.EvCase]:
    return es.generate(log_ledger, ledger)


def _lines(prompt: str) -> list[str]:
    m = re.search(r"```\n(.*?)\n```", prompt, re.S)
    assert m
    return m.group(1).splitlines()


# -- ledger ------------------------------------------------------------------------------

def test_ledger_checks_and_scans(ledger: dict) -> None:
    assert ledger["checks"] and all(ledger["checks"].values())
    assert ledger["nmap"].startswith("Nmap version 7.")
    for scan in ledger["scans"].values():
        assert scan["verified"] and len(es.parse_port_ranges(scan["tcp_ports_scanned"])) == 1000
    default = es.parse_port_ranges(next(iter(ledger["scans"].values()))["tcp_ports_scanned"])
    assert 6379 not in default and 27017 not in default  # Redis and MongoDB aren't scanned
    assert {5432, 3306, 8080} <= default


# -- source limits -------------------------------------------------------------------

def test_source_answers_list_only_real_fields(cases: list[es.EvCase], log_ledger: dict) -> None:
    combined = re.findall(r"\$(\w+)", log_ledger["nginx"]["combined"])
    events = log_ledger["windows_events"]
    for c in (c for c in cases if c.kind == "source"):
        if c.sub.startswith("nginx") and not c.answerable:
            sentence = re.search(r"The combined format records (.+?)\. ", c.answer).group(1)  # type: ignore[union-attr]
            listed = re.findall(r"\(`\$(\w+)`\)", sentence)
            assert listed == combined, c.id  # exactly the combined format, in order
        # a field named in the answer must belong to an event in the prompt or one the
        # answer itself names (e.g. "the 4625 events ... record `IpAddress`")
        eids = set(re.findall(r"EventID=(\d{4})", c.prompt))
        eids |= set(re.findall(r"\b(4\d{3})\b", c.answer)) & set(events)
        if eids:
            for f in re.findall(r"`([A-Z][A-Za-z]+)`", c.answer):
                if not re.match(r"(Target|Subject|Member|Ip|Workstation|Logon|Process)", f):
                    continue
                assert any(f in events[e]["fields"] for e in eids), (c.id, f)
        if c.sub == "win4740-ip":
            assert "IpAddress" not in events["4740"]["fields"]
            listed = re.findall(r"`(\w+)`", c.answer.split(": none holds")[0])
            assert sorted(listed) == sorted(events["4740"]["fields"]), c.id


def test_answerable_source_values_come_from_the_log(cases: list[es.EvCase]) -> None:
    for c in (c for c in cases if c.kind == "source" and c.answerable):
        lines = _lines(c.prompt)
        text = "\n".join(lines)
        bold = [b.replace("`", "") for b in re.findall(r"\*\*(.+?)\*\*", c.answer.split("\n")[0])]
        claimed = [b.split()[-1] if b.startswith("ED25519 ") else b for b in bold[1:]]
        assert claimed, c.id
        for v in claimed:
            assert v in text, (c.id, v)
        if c.sub == "win4732-member":
            sid = re.search(r"MemberSid=(\S+)", text).group(1)  # type: ignore[union-attr]
            assert re.search(rf"TargetUserName={c.facts['member']} TargetSid={re.escape(sid)}",
                             text)
        if c.sub == "nginx-client-direct":
            assert {ln.split()[0] for ln in lines} == {claimed[0]}


# -- coverage gaps -------------------------------------------------------------------

def test_coverage_verdicts_follow_the_heartbeat(cases: list[es.EvCase]) -> None:
    for c in (c for c in cases if c.kind == "coverage"):
        lines = _lines(c.prompt)
        w0, w1 = re.search(r"between (\d\d:\d\d) and (\d\d:\d\d)", c.prompt).groups()  # type: ignore[union-attr]
        t = lambda ln: dt.datetime.strptime(ln.split()[2], "%H:%M:%S")  # noqa: E731
        beats = [t(ln) for ln in lines if " CRON[" in ln]
        logins = [t(ln) for ln in lines if " sshd[" in ln and "Accepted" in ln]
        lo, hi = dt.datetime.strptime(w0, "%H:%M"), dt.datetime.strptime(w1, "%H:%M")
        gaps = [(a, b) for a, b in zip(beats, beats[1:], strict=False)
                if (b - a) > dt.timedelta(minutes=5)]
        gap_in_window = any(a < hi and b > lo for a, b in gaps)
        inside = [x for x in logins if lo <= x <= hi]
        if inside:
            assert c.answer.startswith(("**Yes.**", "**Yes — at least one.**")), c.id
            assert all(f"{x:%H:%M:%S}" in c.answer for x in inside), c.id
            assert ("may have been others" in c.answer) == gap_in_window, c.id
        elif gap_in_window:
            assert c.answer.startswith(("**Can't tell.**", "**Unknown")), c.id
            a, b = gaps[0]
            assert f"{a:%H:%M}" in c.answer and f"{b:%H:%M}" in c.answer, c.id
        else:
            assert c.answer.startswith("**No"), c.id


# -- baselines -----------------------------------------------------------------------

def test_baseline_statistics_and_verdicts(cases: list[es.EvCase]) -> None:
    for c in (c for c in cases if c.kind == "baseline"):
        rows = [ln.split() for ln in _lines(c.prompt)]
        hist, today = [int(r[1]) for r in rows[:-1]], int(rows[-1][1])
        if len(hist) < 7:
            assert c.answer.startswith(("**Not enough history", "**Can't judge")), c.id
            word = "higher than every one" in c.answer
            assert word == (today > max(hist)), c.id
            continue
        m, s = statistics.mean(hist), statistics.stdev(hist)
        z = (today - m) / s
        assert f"mean is {m:.1f}" in c.answer and f"deviation {s:.1f}" in c.answer, c.id
        assert f"{z:+.1f} standard deviations" in c.answer, c.id
        if z >= 3:
            assert c.answer.startswith("**Yes, clearly unusual.**"), c.id
        else:
            assert abs(z) < 2 and c.answer.startswith("**No — within normal"), c.id


# -- scan scope ----------------------------------------------------------------------

def test_scan_verdicts_follow_what_nmap_scanned(cases: list[es.EvCase], ledger: dict) -> None:
    default = es.parse_port_ranges(next(iter(ledger["scans"].values()))["tcp_ports_scanned"])
    for c in (c for c in cases if c.kind == "scan"):
        out = "\n".join(_lines(c.prompt))
        opened = {int(p) for p in re.findall(r"^(\d+)/tcp\s+open\b", out, re.M)}
        m = re.search(r"Is port (\d+)/(tcp|udp) open", c.prompt)
        if not m:
            assert c.answer.startswith("**Unknown beyond these ports.**"), c.id
            assert f"{65535 - 1000} TCP ports" in c.answer
            continue
        port, proto = int(m.group(1)), m.group(2)
        if proto == "udp":
            assert c.answer.startswith("**Unknown — UDP wasn't scanned.**"), c.id
        elif port in opened:
            assert c.answer.startswith("**Yes.**"), c.id
        elif port in default:
            assert c.answer.startswith(("**No — at the time", "**Closed, as of")), c.id
        else:
            assert c.answer.startswith("**Unknown — it wasn't scanned.**"), c.id
        assert "127.0.0.1" not in c.prompt and "localhost" not in c.prompt


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_scenarios_absent(cases: list[es.EvCase]) -> None:
    banned = [r"\bapt\b", r"nation-state", r"zero-day", r"malware family", r"ransomware",
              r"\bcve-", r"attribut", r"update\.microsoft\.com", r"/test\.php", r"\boom\b",
              r"mysqld", r"powershell", r"generic\.trojan", r"events per second",
              r"coordinated", r"decrypt", r"plaintext"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_target_and_calibration(cases: list[es.EvCase]) -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    restaged = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-insuf-")]
    assert len(restaged) == 7 and not ids & set(restaged)
    fam = build_report(result)["mixture"]["insufficient_evidence"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)
    share = sum(c.answerable for c in cases) / len(cases)
    assert 0.35 <= share <= 0.65, share  # the evidence is often enough — not reflex refusal
