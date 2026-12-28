"""The sft_v0.3 incident-response family: tool output re-derived independently.

The tests carry their own cron matcher, a hand-written table of the 2026 DST rules for the
zones used, a wtmp session pairer, a DKIM coverage model (including RFC 6376 relaxed body
canonicalization for `l=`) and a dpkg-verify model, and require each to agree with both the
answer and what the real tools reported (the ledger). They need neither croniter nor dkimpy.
"""

from __future__ import annotations

import datetime as dt
import re

import pytest

from gemma_cyber.data import ir_scenarios as ir
from gemma_cyber.data.builder_v3 import _V2_CONCEPT_OVERLAP, build_report, build_sft_v3


@pytest.fixture(scope="module")
def ledger() -> dict:
    return ir.load_ir_ledger()


@pytest.fixture(scope="module")
def cases(ledger: dict) -> list[ir.IRCase]:
    return ir.generate(ledger)


def _case(cases: list[ir.IRCase], cid: str) -> ir.IRCase:
    return next(c for c in cases if c.id == cid)


# -- processes -------------------------------------------------------------------------

def test_processes(cases: list[ir.IRCase], ledger: dict) -> None:
    P, K = ledger["proc"]["cases"], ledger["proc"]["kernel_thread"]
    assert K["ppid"] == 2 and K["pid2_comm"] == "kthreadd" and K["readlink_rc"] != 0
    for cid, d in P.items():
        c = _case(cases, f"v3-ir-proc-{cid}")
        assert f"{d['row']['pid']:>7} {d['row']['ppid']:>7}" in c.prompt, cid  # real ps row
        if d["exe"] and cid not in ("deleted-open-file", "orphan", "environ", "preload",
                                    "deleted-exe"):
            assert d["exe"] in c.prompt and d["exe"] in c.answer, cid
    de_case = _case(cases, "v3-ir-proc-deleted-exe")
    assert "(deleted)" in de_case.prompt and "/tmp" in de_case.answer
    fk = P["fake-kworker"]
    assert fk["row"]["args"].startswith("[") and fk["row"]["ppid"] != 2
    assert fk["exe"].rsplit("/", 1)[-1] == fk["row"]["comm"]  # comm comes from the executable
    assert "PID 2" in _case(cases, "v3-ir-proc-fake-kworker").answer
    ct = P["comm-truncation"]
    name = ct["exe"].rsplit("/", 1)[-1]
    assert len(ct["row"]["comm"]) == 15 and name[:15] == ct["row"]["comm"] and len(name) > 15
    de = P["deleted-exe"]
    assert de["exe"].endswith(" (deleted)") and de["exe_hash"] == de["sleep_hash"]
    df = P["deleted-open-file"]
    dfa = _case(cases, "v3-ir-proc-deleted-open-file")
    assert "session opened" in df["recovered"]  # the lab really read it back through the fd
    assert f"cat /proc/{df['row']['pid']}/fd/" in dfa.answer
    for line in df["recovered"].strip().splitlines():  # ...but the prompt never shows it
        assert line not in dfa.answer and line not in dfa.prompt
    assert P["orphan"]["row"]["ppid"] == 1
    assert P["preload"]["maps"][0] in P["preload"]["environ"][0]
    assert P["listener"]["row"]["user"] == "www-data"
    assert "/home/" not in str(ledger["proc"])


# -- cron model ------------------------------------------------------------------------

NAMES = {**{m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug",
                                        "sep", "oct", "nov", "dec"], 1)},
         **{d: i for i, d in enumerate(["sun", "mon", "tue", "wed", "thu", "fri", "sat"])}}


def _field(spec: str, lo: int, hi: int) -> set[int]:
    out: set[int] = set()
    for part in spec.split(","):
        rng, _, step = part.partition("/")
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            a, b = (int(NAMES.get(x, x)) for x in rng.split("-"))
        else:
            a = b = int(NAMES.get(rng, rng))
            if step:
                b = hi
        out |= set(range(a, b + 1, int(step) if step else 1))
    return out


def _next_runs(expr: str, start: dt.datetime, n: int) -> list[dt.datetime]:
    mi, ho, dom, mon, dow = expr.split()
    M, H = _field(mi, 0, 59), _field(ho, 0, 23)
    D, MO = _field(dom, 1, 31), _field(mon, 1, 12)
    W = {x % 7 for x in _field(dow, 0, 7)}
    out: list[dt.datetime] = []
    t = start.replace(second=0) + dt.timedelta(minutes=1)
    while len(out) < n:
        if t.month in MO and t.hour in H and t.minute in M:
            day_ok = t.day in D
            wd_ok = (t.isoweekday() % 7) in W
            restricted = dom != "*" and dow != "*"
            if (day_ok or wd_ok) if restricted else (day_ok and wd_ok):
                out.append(t)
        t += dt.timedelta(minutes=1) if t.hour in H and t.month in MO else \
            dt.timedelta(hours=1) - dt.timedelta(minutes=t.minute)
    return out


def test_cron(cases: list[ir.IRCase], ledger: dict) -> None:
    for cid, (_, line, at, n, _) in ir.CRON_PLAN.items():
        expr = " ".join(line.split()[:5])
        want = [x.isoformat() for x in _next_runs(expr, dt.datetime.fromisoformat(at), n)]
        assert ledger["cron"][cid]["next"] == want, (cid, want, ledger["cron"][cid]["next"])
        c = _case(cases, f"v3-ir-cron-{cid}")
        for w in want[:2]:
            hhmm = w[11:16]
            assert hhmm in c.answer or w[:10] in c.answer, (cid, w)
    gaps = [b - a for a, b in zip(*(lambda r: (r, r[1:]))(
        [dt.datetime.fromisoformat(x) for x in ledger["cron"]["every-7"]["next"]]), strict=False)]
    assert dt.timedelta(minutes=4) in gaps  # the :56 -> :00 gap


# -- time zones (hand-written 2026 rules, no tz database) ------------------------------

def _offset(zone: str, local: dt.datetime) -> float:
    if zone == "UTC":
        return 0
    if zone == "Asia/Kolkata":
        return 5.5
    if zone == "Asia/Kathmandu":
        return 5.75
    if zone == "Europe/Berlin":
        return 2 if dt.datetime(2026, 3, 29, 2) <= local < dt.datetime(2026, 10, 25, 3) else 1
    if zone == "Europe/London":
        return 1 if dt.datetime(2026, 3, 29, 1) <= local < dt.datetime(2026, 10, 25, 2) else 0
    if zone == "Australia/Sydney":  # daylight time until 5 Apr, from 4 Oct
        return 10 if dt.datetime(2026, 4, 5, 3) <= local < dt.datetime(2026, 10, 4, 2) else 11
    std = {"America/New_York": -5, "America/Chicago": -6}[zone]
    return std + 1 if dt.datetime(2026, 3, 8, 2) <= local < dt.datetime(2026, 11, 1, 1) else std


def _utc(zone: str, local: str) -> str:
    t = dt.datetime.fromisoformat(local)
    return (t - dt.timedelta(hours=_offset(zone, t))).strftime("%Y-%m-%d %H:%M UTC")


def test_timelines(cases: list[ir.IRCase], ledger: dict) -> None:
    for cid, p in ir.TZ_PLAN.items():
        r = ledger["tz"][cid]
        c = _case(cases, f"v3-ir-tz-{cid}")
        if "iso" in p:
            order = sorted(r["items"], key=lambda x: dt.datetime.fromisoformat(x["src"]))
            assert [x["utc"] for x in order] == sorted(x["utc"] for x in r["items"])
            assert c.answer.index(order[0]["src"]) < c.answer.index(order[-1]["src"])
            continue
        for (local, zone), item in zip(p["items"], r["items"], strict=True):
            if cid in ("spring-gap", "fall-ambiguous"):
                continue
            assert item["utc"] == _utc(zone, local), (cid, item)
            assert item["utc"] in c.answer or cid in ("elapsed-fall", "elapsed-spring",
                                                     "dst-mismatch"), cid
    gap = ledger["tz"]["spring-gap"]["items"][0]
    assert not gap["exists"] and "invalid date" in gap["gnu"]
    amb = ledger["tz"]["fall-ambiguous"]["items"][0]
    assert amb["fold0"] == "2026-11-01 05:30 UTC" and amb["fold1"] == "2026-11-01 06:30 UTC"
    assert "2 h 20 min" in _case(cases, "v3-ir-tz-elapsed-fall").answer
    assert "20 minutes" in _case(cases, "v3-ir-tz-elapsed-spring").answer
    ny, lon = (_offset(z, dt.datetime(2026, 3, 20, 12)) for z in ("America/New_York",
                                                                    "Europe/London"))
    assert lon - ny == 4 == ledger["tz"]["dst-mismatch"]["diff"]


# -- login records ---------------------------------------------------------------------

def _records(lines: list[str]) -> list[dict]:
    out = []
    for ln in lines:
        f = [x.strip() for x in re.findall(r"\[([^\]]*)\]", ln)]
        out.append({"type": int(f[0]), "pid": int(f[1]), "user": f[3], "line": f[4],
                    "time": dt.datetime.fromisoformat(f[7].split(",")[0])})
    return out


def test_logins(cases: list[ir.IRCase], ledger: dict) -> None:
    for cid, p in ir.WTMP_PLAN.items():
        recs = _records(p["wtmp"])
        out = ledger["wtmp"][cid]["last"]
        for i, r in enumerate(recs):
            if r["type"] != 7:
                continue
            end = next((x for x in recs[i + 1:] if x["type"] in (8, 2) and
                        (x["type"] == 2 or x["line"] == r["line"])), None)
            line = next(x for x in out if x.startswith(r["user"]))
            if end is None:
                assert "gone - no logout" in line, cid  # copied file, old record
            elif end["type"] == 2:
                mins = int((end["time"] - r["time"]).total_seconds() // 60)
                assert "crash" in line and f"({mins // 60:02d}:{mins % 60:02d})" in line, cid
            else:
                mins = int((end["time"] - r["time"]).total_seconds() // 60)
                assert f"({mins // 60:02d}:{mins % 60:02d})" in line, cid
        if not any(r["type"] == 1 for r in recs):
            assert all("still running" in x for x in out if x.startswith("reboot")), cid
    fails = _records(ir.WTMP_PLAN["fail-then-success"]["btmp"])
    ok = _records(ir.WTMP_PLAN["fail-then-success"]["wtmp"])[1]
    assert int((ok["time"] - fails[-1]["time"]).total_seconds()) == 16
    assert "16 seconds" in _case(cases, "v3-ir-wtmp-fail-then-success").answer
    assert all(ledger["sources"]["util_linux_last_c"]["text_checks"].values())


# -- DKIM ------------------------------------------------------------------------------

def _relaxed_body(body: str) -> str:
    lines = [re.sub(r"[ \t]+", " ", ln).rstrip(" ") for ln in body.split("\r\n")]
    while lines and lines[-1] == "":
        lines.pop()
    return "\r\n".join(lines) + "\r\n"


def _expect_dkim(p: dict) -> str:
    if p.get("selector") not in (None, "mx2026"):
        return "fail"
    c = p.get("change")
    if not c:
        return "pass"
    if c[0] == "add":
        return "pass" if c[1].split(":")[0].lower() not in ir.DKIM_SIGNED else "fail"
    if c[0] == "header":
        return "fail" if c[1].split(":")[0].lower() in ir.DKIM_SIGNED else "pass"
    if c[0] == "append":
        return "pass" if p.get("length") else "fail"
    body = ir.DKIM_BASE.split("\r\n\r\n", 1)[1]
    changed = body.replace(c[1], c[2], 1)
    if p.get("canon", "relaxed/relaxed").endswith("relaxed"):
        return "pass" if _relaxed_body(changed) == _relaxed_body(body) else "fail"
    return "pass" if changed == body else "fail"


def test_dkim(cases: list[ir.IRCase], ledger: dict) -> None:
    for cid, p in ir.DKIM_PLAN.items():
        want = _expect_dkim(p)
        assert ledger["dkim"][cid]["result"] == want, (cid, want)
        a = _case(cases, f"v3-ir-dkim-{cid}").answer
        if cid == "other-domain":
            assert a.startswith("**No.**") and want == "pass"  # passes, but not aligned
        elif cid == "valid":  # "what does that pass prove?"
            assert a.startswith("**That it was signed with") and want == "pass"
        elif cid == "replyto-added":  # "does DKIM catch it?" -> no, it still passes
            assert a.startswith("**No — DKIM still passes") and want == "pass"
        else:
            assert a.startswith("**Yes" if want == "pass" else "**No"), (cid, a[:30])
    body = ir.DKIM_BASE.split("\r\n\r\n", 1)[1]
    assert ledger["dkim"]["length-tag"]["l"] == str(len(_relaxed_body(body).encode()))
    assert ledger["dkim"]["replyto-added"]["h"].replace(" ", "").split(":") == ir.DKIM_SIGNED


def test_dkim_prompts_state_what_was_verified(cases: list[ir.IRCase], ledger: dict) -> None:
    """A DKIM-Signature header alone can't show a pass: each prompt must carry the
    evidence its answer relies on (Codex, review of c3c2756)."""
    evidence = {"valid": "against the key published in DNS: `dkim=pass`",
                "no-key": "The DNS lookup for the key returns nothing",
                "other-domain": "DKIM verifies."}
    for cid, p in ir.DKIM_PLAN.items():
        prompt = _case(cases, f"v3-ir-dkim-{cid}").prompt
        if p.get("change"):
            assert ledger["dkim"][cid]["original"] == "pass", cid
            assert "The sender's copy, with this same signature, verifies" in prompt, cid
        else:
            assert evidence[cid] in prompt, cid
    a = _case(cases, "v3-ir-dkim-valid").answer
    assert "anyone can put a `DKIM-Signature` header in a message" in a


# -- dpkg --verify ---------------------------------------------------------------------

def _expect_dpkg(ops: list[str]) -> list[str]:
    changed: dict[str, str] = {}
    rehashed = set()
    for op in ops:
        verb, path, *_ = op.split(":", 2)
        if verb == "write":
            changed[path] = "??5??????"
        elif verb == "rm":
            changed[path] = "missing  "
        elif verb == "rehash":
            rehashed.add(path)
    out = []
    for path, flag in changed.items():
        if path in rehashed:
            continue
        conf = path.startswith("/etc/")
        out.append(f"{flag} {'c' if conf else ' '} {path}")
    return out


def test_dpkg(cases: list[ir.IRCase], ledger: dict) -> None:
    for cid, p in ir.DPKG_PLAN.items():
        got = ledger["dpkg"][cid]["output"]
        assert got == _expect_dpkg(p["ops"]), (cid, got)
        prompt = _case(cases, f"v3-ir-dpkg-{cid}").prompt
        assert ("\n".join(got) or "(no output)") in prompt


# -- distance from the benchmarks ------------------------------------------------------

def test_reserved_concepts_absent(cases: list[ir.IRCase]) -> None:
    banned = [r"isolat", r"power(ed)? off", r"volatil", r"chain of custody", r"reimag",
              r"web ?shell", r"revok", r"refresh token", r"\bmfa\b", r"oauth", r"krbtgt",
              r"gmsa", r"golden ticket", r"timestomp", r"standard_information", r"\$file_name",
              r"exfiltrat", r"\bnist\b", r"containment", r"eradicat", r"ransom",
              r"impossible travel", r"lessons learned", r"lateral", r"correlation"]
    for c in cases:
        text = (c.prompt + "\n" + c.answer).lower()
        for pat in banned:
            assert not re.search(pat, text), (c.id, pat)


def test_exclusions_and_target() -> None:
    result = build_sft_v3()
    ids = {i.id for i in result.items}
    excluded = [k for k in _V2_CONCEPT_OVERLAP if k.startswith("train-ir-")]
    assert len(excluded) == 9 and not ids & set(excluded)
    assert "train-ir-tabletop-purpose" in ids
    fam = build_report(result)["mixture"]["incident_response"]
    assert fam["target"] <= fam["count"] <= int(fam["target"] * 1.15)


# -- answers cite only evidence the prompt shows ------------------------------------------

_EVIDENCE = re.compile(r"\b[0-9a-f]{12,}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")


def test_answers_cite_only_evidence_in_the_prompt(cases: list[ir.IRCase]) -> None:
    """No hash, address or timestamp may appear in an answer unless the prompt shows it."""
    for c in cases:
        unseen = {m for m in _EVIDENCE.findall(c.answer) if m not in c.prompt}
        assert not unseen, (c.id, unseen)


def test_process_answers_make_no_claims_about_unseen_history(cases: list[ir.IRCase],
                                                            ledger: dict) -> None:
    assert ledger["checks"]["shell:env-sets-child-only"]
    env = _case(cases, "v3-ir-proc-environ").answer
    assert "only for this command" in env and "the shell that started this process was" not in env
    assert "This one was launched" not in _case(cases, "v3-ir-proc-orphan").answer
    assert "on this host" not in _case(cases, "v3-ir-proc-fake-kworker").answer
    pkt = _case(cases, "v3-ir-proc-packet-socket")
    assert f"`{ledger['proc']['cases']['packet-socket']['row']['comm']}` PID" in pkt.answer
    exe = _case(cases, "v3-ir-proc-deleted-exe")
    d = ledger["proc"]["cases"]["deleted-exe"]
    assert f"{d['exe_hash']}  /proc/" in exe.prompt and f"{d['sleep_hash']}  /usr/bin/sleep" in exe.prompt


def test_suid_search_has_no_mtime_filter(cases: list[ir.IRCase], ledger: dict) -> None:
    """`chmod` changes ctime, not mtime: `-newer` misses a SUID bit added to an old binary."""
    assert ledger["checks"]["dpkg:suid-find-needs-no-mtime-filter"]
    a = _case(cases, "v3-ir-dpkg-suid-added").answer
    assert "`find / -xdev -type f -perm -4000`" in a
    assert not re.search(r"-perm -4000 -newer", a)


def test_dpkg_answers_name_no_unseen_modification(cases: list[ir.IRCase]) -> None:
    for c in (c for c in cases if c.id.startswith("v3-ir-dpkg-")):
        for hidden in ("crond-helper", "EXTRA_OPTS", "were rewritten too"):
            assert hidden not in c.answer or hidden in c.prompt, (c.id, hidden)
