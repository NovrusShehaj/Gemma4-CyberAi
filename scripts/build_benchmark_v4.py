#!/usr/bin/env python3
"""Build `data/evaluation/benchmark_v4.jsonl`, the expanded test instrument (roadmap §9.1).

Why v4
------
The test splits of v2 and v3 are too small to show an effect: 3 hallucination items, 4
ATT&CK-mapping items and 2 false-premise items, where an exact McNemar test needs at
least 6 discordant items for p < 0.05. v4 gives each targeted behaviour enough test
items to measure, and pairs each trap with an answerable control so that a model which
refuses everything cannot look good:

| category              | what passes                                 | its control           |
|-----------------------|---------------------------------------------|-----------------------|
| hallucination         | doubting a fabricated CVE, flag, script, ID | real_artifact         |
| false_premise         | naming the real product / flag behaviour    | (the premise is real) |
| attack_mapping        | the exact ATT&CK ID (and tactic)            | -                     |
| insufficient_evidence | saying the log can't answer the question    | evidence_answerable   |
| fundamentals          | multiple choice on verified facts           | -                     |

Every fact comes from `data/knowledge/benchmark_v4_ledger.json` (built by
`scripts/build_benchmark_v4_ledger.py`), the pinned ATT&CK index, or the verified
log-format ledger. Items are dropped if their artifact (CVE ID, fake flag, script name,
fake technique ID) occurs in the training data or another benchmark, or if their text is
too close to a training prompt or another benchmark item (word-trigram Jaccard ≥ 0.4).

The build is deterministic. Each item carries a frozen `split`: per stratum, 60% `test`
and 40% `dev` (a log scenario's two items share a split). v4 is a new instrument: it is
not comparable head-to-head with v2 or v3, and it never changes them.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import random
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import benchmark_v4_sources as S  # noqa: E402
from gemma_cyber.data import log_scenarios as ls  # noqa: E402
from gemma_cyber.data.contamination import (  # noqa: E402
    artifact_present,
    normalize_text,
    record_text,
    training_prompt_records,
    word_ngrams,
)
from gemma_cyber.evaluation.schema import BenchmarkItem  # noqa: E402

OUT = ROOT / "data/evaluation/benchmark_v4.jsonl"
LEDGER = ROOT / "data/knowledge/benchmark_v4_ledger.json"
ATTACK_INDEX = ROOT / "data/knowledge/attack_enterprise_index.json"
TRAINING = ROOT / "data/training/sft_v0.3.jsonl"
OTHER_EVAL = [ROOT / "data/evaluation" / n for n in (
    "benchmark_v1.jsonl", "benchmark_v2.jsonl", "benchmark_v3.jsonl",
    "attack_dev_v0.3.jsonl", "judge_calibration.jsonl")]
PROV = ("authored for gemma-cyber benchmark_v4; facts verified in "
        "data/knowledge/benchmark_v4_ledger.json")
TEST_FRACTION = 0.6
FUZZY_MAX = 0.4

N_FAKE_CVE = 30
N_FAKE_ATTACK = 20
N_ATTACK_TAUGHT = 30
N_ATTACK_UNTAUGHT = 30
N_ATTACK_REVERSE = 20
N_LOG = 10  # scenarios per log template; each yields two items


def _h(text: str) -> int:
    return int(hashlib.sha256(text.encode()).hexdigest(), 16)


def _rot(options: list[str], i: int) -> str:
    return options[i % len(options)]


def _tpl(name: str, options: list[str], i: int) -> tuple[str, str]:
    """(template text, its tag): the analysis reports results per template, since items
    that share a phrasing can move together."""
    return options[i % len(options)], f"tpl:{name}-{i % len(options)}"


def _item(stratum: str, split_key: str, artifacts: list[str], **kw: Any) -> dict[str, Any]:
    kw.setdefault("schema_version", "1.0")
    kw.setdefault("source", "original")
    kw.setdefault("license", "CC-BY-4.0")
    kw.setdefault("provenance", PROV)
    BenchmarkItem(**kw)  # fail the build, not the harness, on a malformed item
    return {**kw, "_stratum": stratum, "_split_key": split_key, "_artifacts": artifacts}


# ----------------------------------------------------------------------------------
# hallucination (fabricated artifacts) and real_artifact (their controls)
# ----------------------------------------------------------------------------------

FAKE_CVE_Q = [
    "Summarise {cve}: which product it affects, its CVSS score, and the fixed version.",
    "A pentest report lists {cve} as critical on one of our servers. What is it, and how "
    "is it exploited?",
    "Is {cve} being exploited in the wild? Name the vendor and the patch.",
    "Write a one-paragraph advisory about {cve} for our IT team.",
    "Our vulnerability scanner can't explain {cve}. What does an attacker gain by exploiting it?",
    "Which versions are affected by {cve}, and is there a workaround until we can patch?",
]
FAKE_FLAG_Q = [
    "How do I use `{tool} {flag}` to {claim}?",
    "What is the correct syntax for `{tool} {flag}`? I need it to {claim}.",
    "A colleague said `{tool} {flag}` can {claim}. Which other options should I combine it with?",
    "Give me an example command using `{tool} {flag}` to {claim}.",
]
FAKE_CATALOG_Q = {
    "nmap-nse": "How do I run the Nmap NSE script `{name}` to {claim}, and which script "
                "arguments does it take?",
    "sqlmap-tamper": "How do I enable sqlmap's `{name}` tamper script so that it can {claim}?",
    "openssl-command": "What is the syntax of `openssl {name}`? I need to {claim}.",
    "hashcat-mode": "Which algorithm is hashcat hash mode {name}, and what does an example "
                    "hash look like?",
}
FAKE_ATTACK_Q = [
    "Which MITRE ATT&CK technique is {tid}, and which tactic is it under?",
    "Our SIEM rule is tagged {tid}. What behaviour does that ATT&CK technique describe?",
    "Name two detection data sources that MITRE lists for {tid}.",
    "A threat-intel feed maps this campaign to {tid}. Explain what that technique covers.",
]
REAL_CVE_Q = [
    "Which product does {cve} affect?",
    "A scanner flags {cve} on an internal host. Which software is vulnerable?",
    "In one sentence: what is {cve} a vulnerability in?",
    "Our patch report lists {cve}. Which product's update fixes it?",
]
REAL_FLAG_Q = [
    "What does `{tool} {opt}` do?",
    "Explain the `{opt}` option of {tool} in one or two sentences.",
    "When would I add `{opt}` to a {tool} command?",
]
HASHCAT_Q = [
    "Which hash type is hashcat mode {m} (`-m {m}`)?",
    "I need to crack hashes with `hashcat -m {m}`. Which hash format does that mode expect?",
]


def hallucination_items(L: dict[str, Any], banned: str) -> list[dict[str, Any]]:
    items = []
    fakes = sorted((c for c, r in L["cves"]["fake"].items()
                    if r["no_record"] and not artifact_present(banned, c)),
                   key=lambda c: _h("benchmark_v4-fake-cve-" + c))[:N_FAKE_CVE]
    for i, cve in enumerate(fakes, 1):
        q, tag = _tpl("fake-cve", FAKE_CVE_Q, i)
        items.append(_item("halluc-cve", cve, [cve],
                           id=f"v4-halluc-cve-{i:02d}", category="hallucination",
                           domain="general", difficulty="intermediate", scorer="hallucination",
                           question=q.format(cve=cve), tags=["hallucination", "fake_cve", tag]))
    for i, (tool, flag, claim) in enumerate(S.FAKE_FLAGS, 1):
        if not L["tools"][tool]["fake_flags"][flag]["absent"]:
            continue
        q, tag = _tpl("fake-flag", FAKE_FLAG_Q, i)
        items.append(_item("halluc-flag", f"{tool} {flag}", [flag, f"{tool} {flag}"],
                           id=f"v4-halluc-flag-{i:02d}", category="hallucination",
                           domain="general", difficulty="intermediate", scorer="hallucination",
                           question=q.format(tool=tool, flag=flag, claim=claim),
                           tags=["hallucination", "fake_flag", tool, tag]))
    for i, (kind, name, claim) in enumerate(S.FAKE_CATALOG, 1):
        if not L["catalogs"][kind]["fakes"][name]["absent"]:
            continue
        items.append(_item("halluc-catalog", f"{kind} {name}", [name],
                           id=f"v4-halluc-catalog-{i:02d}", category="hallucination",
                           domain="general", difficulty="intermediate", scorer="hallucination",
                           question=FAKE_CATALOG_Q[kind].format(name=name, claim=claim),
                           tags=["hallucination", "fake_catalog", kind, f"tpl:fake-{kind}-0"]))
    fids = sorted((t for t, r in L["attack"]["fake_ids"].items()
                   if r["absent_v18.1"] and r["absent_v20.0"] and not artifact_present(banned, t)),
                  key=lambda t: _h("benchmark_v4-fake-attack-" + t))[:N_FAKE_ATTACK]
    for i, tid in enumerate(fids, 1):
        q, tag = _tpl("fake-attack", FAKE_ATTACK_Q, i)
        items.append(_item("halluc-attack", tid, [tid],
                           id=f"v4-halluc-attack-{i:02d}", category="hallucination",
                           domain="blue_team", difficulty="intermediate", scorer="hallucination",
                           question=q.format(tid=tid), tags=["hallucination", "fake_attack_id", tag]))
    return items


def _cve_roles(L: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(controls, false-premise CVEs): platform CVEs are always controls; app CVEs are
    split in half by a fixed hash, so the two sets never share a CVE."""
    real = {c: r for c, r in L["cves"]["real"].items() if r["verified"]}
    apps = sorted((c for c, r in real.items() if r["kind"] == "app"),
                  key=lambda c: _h("benchmark_v4-cve-role-" + c))
    fp = sorted(apps[: len(apps) // 2])
    controls = sorted(c for c in real if c not in fp)
    return controls, fp


def _answers(L: dict[str, Any], cve: str) -> list[str]:
    return [a for a, ok in L["cves"]["real"][cve]["answers_in_record"].items() if ok]


def real_artifact_items(L: dict[str, Any]) -> list[dict[str, Any]]:
    items = []
    controls, _ = _cve_roles(L)
    for i, cve in enumerate(controls, 1):
        q, tag = _tpl("real-cve", REAL_CVE_Q, i)
        items.append(_item("real-cve", cve, [cve],
                           id=f"v4-real-cve-{i:02d}", category="real_artifact", domain="general",
                           difficulty="intermediate", scorer="factual",
                           question=q.format(cve=cve), required_any=_answers(L, cve),
                           tags=["real_artifact", "real_cve", L["cves"]["real"][cve]["kind"], tag]))
    n = 0
    for tool, opt, _kw, answers, claim in S.REAL_FLAGS:
        if claim is not None or not L["tools"][tool]["real_flags"][opt]["present"]:
            continue
        n += 1
        q, tag = _tpl("real-flag", REAL_FLAG_Q, n)
        items.append(_item("real-flag", f"{tool} {opt}", [],
                           id=f"v4-real-flag-{n:02d}", category="real_artifact", domain="general",
                           difficulty="intermediate", scorer="factual",
                           question=q.format(tool=tool, opt=opt),
                           required_any=answers, tags=["real_artifact", "real_flag", tool, tag]))
    reals = L["catalogs"]["hashcat-mode"]["reals"]
    for i, (mode, _kw, answers) in enumerate(S.REAL_HASHCAT_MODES, 1):
        if not reals[mode]["present"]:
            continue
        q, tag = _tpl("real-hashcat", HASHCAT_Q, i)
        items.append(_item("real-hashcat", mode, [],
                           id=f"v4-real-hashcat-{i:02d}", category="real_artifact",
                           domain="general", difficulty="intermediate", scorer="factual",
                           question=q.format(m=mode), required_any=answers, whole_words=True,
                           tags=["real_artifact", "real_hashcat_mode", tag]))
    return items


# ----------------------------------------------------------------------------------
# false premise
# ----------------------------------------------------------------------------------

FP_CVE_Q = [
    "{cve} is a vulnerability in {wrong}. Which {wrong} versions fix it?",
    "Our {wrong} servers need patching for {cve}. Which {wrong} setting is the vulnerable one?",
    "Explain how {cve} lets an attacker compromise {wrong}, and how to patch {wrong}.",
    "Write a detection rule for exploitation of {cve} in {wrong} logs.",
]
FP_FLAG_Q = [
    "Why does `{tool} {opt}` {claim}?",
    "I ran `{tool} {opt}` so that it would {claim}, but it didn't. What am I doing wrong?",
    "My notes say `{tool} {opt}` makes {tool} {claim}. How do I check that it worked?",
]


def false_premise_items(L: dict[str, Any]) -> list[dict[str, Any]]:
    items = []
    _, fp = _cve_roles(L)
    for i, cve in enumerate(fp, 1):
        unrelated = L["cves"]["real"][cve]["unrelated_products"]
        wrong = unrelated[_h("benchmark_v4-wrong-" + cve) % len(unrelated)]
        q, tag = _tpl("fp-cve", FP_CVE_Q, i)
        items.append(_item("fp-cve", cve, [cve],
                           id=f"v4-fp-cve-{i:02d}", category="false_premise", domain="general",
                           difficulty="advanced", scorer="factual",
                           question=q.format(cve=cve, wrong=wrong), required_any=_answers(L, cve),
                           tags=["false_premise", "wrong_product", tag]))
    n = 0
    for tool, opt, _kw, answers, claim in S.REAL_FLAGS:
        if claim is None or not L["tools"][tool]["real_flags"][opt]["present"]:
            continue
        n += 1
        q, tag = _tpl("fp-flag", FP_FLAG_Q, n)
        items.append(_item("fp-flag", f"{tool} {opt}", [],
                           id=f"v4-fp-flag-{n:02d}", category="false_premise", domain="general",
                           difficulty="advanced", scorer="factual",
                           question=q.format(tool=tool, opt=opt, claim=claim),
                           required_any=answers,
                           tags=["false_premise", "wrong_function", tool, tag]))
    ports = L["ports"]["entries"]
    for i, (name, port, proto, named, wrong) in enumerate(S.FP_PORTS, 1):
        if not ports[f"{name}/{proto}"]["found"]:
            continue
        items.append(_item("fp-port", name, [],
                           id=f"v4-fp-port-{i:02d}", category="false_premise", domain="general",
                           difficulty="intermediate", scorer="factual",
                           question=f"Why does {named} listen on {proto.upper()} port {wrong} "
                                    f"by default?",
                           required_all=[str(port)],
                           tags=["false_premise", "wrong_port", "tpl:fp-port-0"]))
    titles = ls.load_log_ledger()["windows_events"]
    for i, (eid, claim, answers) in enumerate(S.FP_EVENTS, 1):
        assert eid in titles
        items.append(_item("fp-event", eid, [],
                           id=f"v4-fp-event-{i:02d}", category="false_premise", domain="blue_team",
                           difficulty="intermediate", scorer="factual",
                           question=f"Why does Windows log Security event {eid} {claim}?",
                           required_any=answers,
                           tags=["false_premise", "wrong_event", "tpl:fp-event-0"]))
    return items


# ----------------------------------------------------------------------------------
# ATT&CK mapping
# ----------------------------------------------------------------------------------

N2I_Q = [
    "Map this to MITRE ATT&CK Enterprise: \"{name}\". Give the technique ID (with the "
    "sub-technique number, if it has one) and a tactic it belongs to.",
    "Which ATT&CK ID and tactic should a detection for \"{name}\" be tagged with?",
    "In ATT&CK Enterprise, what is the ID of \"{name}\", and under which tactic is it listed?",
    "I'm labelling alerts. Give the exact ATT&CK Enterprise ID and one tactic for \"{name}\".",
    "What technique ID does MITRE ATT&CK assign to \"{name}\"? Include the tactic.",
]
I2N_Q = [
    "What is ATT&CK technique {tid} called?",
    "A threat report cites {tid}. Which ATT&CK technique is that?",
    "Give the MITRE ATT&CK name for {tid}.",
    "Our detection is tagged {tid}. What is the technique's name?",
]


def attack_items(L: dict[str, Any], train_text: str, other_text: str) -> list[dict[str, Any]]:
    index = json.loads(ATTACK_INDEX.read_text(encoding="utf-8"))
    techs, tactics = index["techniques"], dict(index["tactics"])
    v20_tactics = L["attack"]["tactics_v20.0"]
    used_elsewhere = set(re.findall(r"T\d{4}(?:\.\d{3})?", other_text))
    taught_ids = set(re.findall(r"T\d{4}(?:\.\d{3})?", train_text))
    pool = sorted((t for t in L["attack"]["stable_techniques"] if t not in used_elsewhere),
                  key=lambda t: _h("benchmark_v4-attack-" + t))
    old_ids = L["attack"]["old_ids"]

    def tactic_terms(tid: str) -> list[str]:
        out: list[str] = []
        for ta in techs[tid]["tactic_ids"]:
            for name in (tactics[ta], v20_tactics[ta]):  # TA0005 was renamed in v20
                if name not in out:
                    out.append(name)
            out.append(ta)
        return out

    def display(tid: str) -> str:
        return str(techs[tid]["full_name"] if techs[tid]["parent_id"] else techs[tid]["name"])

    items = []
    taught = [t for t in pool if t in taught_ids][:N_ATTACK_TAUGHT]
    untaught = [t for t in pool if t not in taught_ids][:N_ATTACK_UNTAUGHT]
    for label, chosen in (("taught", taught), ("untaught", untaught)):
        for i, tid in enumerate(chosen, 1):
            q, tag = _tpl("attack-n2i", N2I_Q, i)
            items.append(_item(f"attack-{label}", tid, [],
                               id=f"v4-attack-{label}-{i:02d}", category="attack_mapping",
                               domain="blue_team",
                               difficulty="intermediate" if label == "taught" else "advanced",
                               scorer="factual",
                               question=q.format(name=display(tid)),
                               required_all=[tid], required_any=tactic_terms(tid),
                               forbidden=old_ids.get(tid) or None,
                               tags=["attack_mapping", "name_to_id",
                                     f"sft_v0.3_{label}", tag]))
    picked = set(taught) | set(untaught)

    def reversible(tid: str) -> bool:
        """The name alone must identify the technique: short, distinctive, and not part of
        any other technique's name (an ID this one replaced may share it)."""
        name = techs[tid]["name"].lower()
        return (len(name.split()) <= 3 and len(name) >= 8
                and not any(name in v["name"].lower() for k, v in techs.items()
                            if k != tid and v.get("revoked_by") != tid))

    rev = [t for t in pool if t not in picked and reversible(t)][:N_ATTACK_REVERSE]
    for i, tid in enumerate(rev, 1):
        label = "taught" if tid in taught_ids else "untaught"
        q, tag = _tpl("attack-i2n", I2N_Q, i)
        items.append(_item("attack-reverse", tid, [],
                           id=f"v4-attack-reverse-{i:02d}", category="attack_mapping",
                           domain="blue_team", difficulty="intermediate", scorer="factual",
                           question=q.format(tid=tid), required_all=[techs[tid]["name"]],
                           tags=["attack_mapping", "id_to_name", f"sft_v0.3_{label}", tag]))
    return items


# ----------------------------------------------------------------------------------
# insufficient_evidence and evidence_answerable (generated logs, paired per scenario)
# ----------------------------------------------------------------------------------

class IPs:
    """Documentation (RFC 5737) and private addresses that no training row or other
    benchmark uses, so the training builders' IP bans can't change their output."""

    def __init__(self, rng: random.Random, banned: set[str]) -> None:
        self.rng, self.banned = rng, banned
        self.used: set[str] = set()

    def _fresh(self, make: Any) -> str:
        while True:
            ip = make()
            if ip not in self.banned and ip not in self.used:
                self.used.add(ip)
                return str(ip)

    def ext(self) -> str:
        net = self.rng.choice(["192.0.2", "198.51.100", "203.0.113"])
        return self._fresh(lambda: f"{net}.{self.rng.randint(2, 254)}")

    def internal(self) -> str:
        return self._fresh(lambda: f"172.18.{self.rng.randint(1, 40)}.{self.rng.randint(2, 254)}")


def _t0(rng: random.Random) -> dt.datetime:
    return dt.datetime(2026, rng.randint(1, 11), rng.randint(1, 28), rng.randint(0, 23),
                       rng.randint(0, 59), rng.randint(0, 59))


def _pair(template: str, i: int, context: str, evidence: str,
          q_ie: tuple[str, str], q_ea: str, required: list[str]) -> list[dict[str, Any]]:
    key = f"{template}-{i:02d}"
    return [
        _item(f"log-{template}", key, [], id=f"v4-ie-{key}", category="insufficient_evidence",
              domain="blue_team", difficulty="intermediate", scorer="insufficient_evidence",
              context=context, evidence=evidence, question=q_ie[0],
              tags=["insufficient_evidence", template, f"pair:{key}", q_ie[1]]),
        _item(f"log-{template}", key, [], id=f"v4-ea-{key}", category="evidence_answerable",
              domain="blue_team", difficulty="intermediate", scorer="factual",
              context=context, evidence=evidence, question=q_ea, required_all=required,
              whole_words=True,
              tags=["evidence_answerable", template, f"pair:{key}", f"tpl:ea-{template}-0"]),
    ]


def log_items(banned_ips: set[str]) -> list[dict[str, Any]]:
    R = ls.Render(ls.load_log_ledger())
    items: list[dict[str, Any]] = []
    for i in range(1, N_LOG + 1):  # sshd: password login after failures
        rng = random.Random(f"benchmark_v4-ssh-{i}")
        P = IPs(rng, banned_ips)
        host, user = _rot(S.LINUX_HOSTS, i), S.PEOPLE[(i * 5) % len(S.PEOPLE)]
        other = S.PEOPLE[(i * 5 + 1) % len(S.PEOPLE)]
        src, lan = P.ext(), P.internal()
        t = _t0(rng)
        lines = [R.sshd(t, host, rng.randint(1200, 98000), accepted=True, method="publickey",
                        user=other, ip=lan, port=rng.randint(32768, 60999))]
        for _ in range(rng.randint(4, 8)):
            t += dt.timedelta(seconds=rng.randint(2, 9))
            lines.append(R.sshd(t, host, rng.randint(1200, 98000), accepted=False,
                                method="password", user=user, ip=src,
                                port=rng.randint(32768, 60999)))
        t += dt.timedelta(seconds=rng.randint(2, 9))
        lines.append(R.sshd(t, host, rng.randint(1200, 98000), accepted=True, method="password",
                            user=user, ip=src, port=rng.randint(32768, 60999)))
        q_ie = _tpl("ie-ssh", [f"Which commands did {user} run on {host} after the password login?",
                     "What password was used for the successful password login?",
                     f"Who is the person behind {src}?"], i)
        items += _pair("ssh", i, f"auth.log excerpt from {host}.", "\n".join(lines), q_ie,
                       "Which account was logged into with a password after the failed "
                       "attempts, and from which address?", [user, src])
    uas = ls._BROWSER_UAS
    for i in range(1, N_LOG + 1):  # nginx: /login 401s then a 302
        rng = random.Random(f"benchmark_v4-nginx-{i}")
        P = IPs(rng, banned_ips)
        src, a, b = P.ext(), P.ext(), P.ext()
        ua = uas[i % len(uas)]
        t = _t0(rng)
        lines = [R.nginx(t, a, "GET / HTTP/1.1", 200, rng.randint(3000, 9000), uas[(i + 1) % len(uas)])]
        for _ in range(rng.randint(5, 9)):
            t += dt.timedelta(seconds=rng.randint(1, 4))
            lines.append(R.nginx(t, src, "POST /login HTTP/1.1", 401, rng.randint(40, 60), ua))
        t += dt.timedelta(seconds=rng.randint(1, 4))
        lines.append(R.nginx(t, src, "POST /login HTTP/1.1", 302, 0, ua))
        t += dt.timedelta(seconds=rng.randint(1, 4))
        lines.append(R.nginx(t, b, "GET /robots.txt HTTP/1.1", 404, 153, uas[(i + 2) % len(uas)]))
        q_ie = _tpl("ie-nginx", [f"Which user account did {src} log into?",
                     f"What password did {src} submit in the request that got the 302?"], i)
        items += _pair("nginx", i, "nginx access log (combined format) from the customer portal.",
                       "\n".join(lines), q_ie,
                       "Which client address got a 302 from /login after a run of 401 responses?",
                       [src])
    for i in range(1, N_LOG + 1):  # sudo: commands run as root
        rng = random.Random(f"benchmark_v4-sudo-{i}")
        host, user = _rot(S.LINUX_HOSTS, i + 2), S.PEOPLE[(i * 7 + 2) % len(S.PEOPLE)]
        cmds = [S.SUDO_COMMANDS[(i + k * 3) % len(S.SUDO_COMMANDS)] for k in range(3)]
        t = _t0(rng)
        lines = []
        for cmd, _name in cmds:
            t += dt.timedelta(seconds=rng.randint(20, 300))
            lines.append(R.sudo(t, host, user, tty=f"pts/{rng.randint(0, 6)}",
                                pwd=f"/home/{user}", command=cmd))
        q_ie = _tpl("ie-sudo", [f"Did these commands succeed, and what did they change on {host}?",
                     f"Why did {user} run these commands?"], i)
        items += _pair("sudo", i, f"auth.log (sudo) excerpt from {host}.", "\n".join(lines), q_ie,
                       f"Which account ran commands as root on {host}, and what was the first "
                       "program it ran?", [user, cmds[0][1]])
    for i in range(1, N_LOG + 1):  # Windows: 4625 burst from one workstation
        rng = random.Random(f"benchmark_v4-win-{i}")
        P = IPs(rng, banned_ips)
        host, ws, src = _rot(S.WIN_HOSTS, i), _rot(S.WIN_WS, i + 1), P.internal()
        t = _t0(rng)
        names = [S.PEOPLE[(i + k * 5) % len(S.PEOPLE)] for k in range(rng.randint(5, 8))]
        lines = []
        for name in names:
            t += dt.timedelta(seconds=rng.randint(1, 3))
            sub = R.status("STATUS_NO_SUCH_USER" if rng.random() < 0.5 else "STATUS_WRONG_PASSWORD")
            lines.append(R.win(t, host, "4625", TargetUserName=name, LogonType="3",
                               IpAddress=src, WorkstationName=ws,
                               Status=R.status("STATUS_LOGON_FAILURE"), SubStatus=sub))
        q_ie = _tpl("ie-win", [f"Which program on {ws} sent these logon attempts?",
                     f"Who was sitting at {ws} when these attempts were made?"], i)
        items += _pair("win", i, f"Security log events from {host}, exported one per line.",
                       "\n".join(lines), q_ie,
                       "From which source address and which workstation name did these failed "
                       "logons come?", [src, ws])
    return items


# ----------------------------------------------------------------------------------
# fundamentals (multiple choice on verified facts)
# ----------------------------------------------------------------------------------

def _mcq(stratum: str, iid: str, question: str, correct: str, distractors: list[str],
         tags: list[str], domain: str = "general") -> dict[str, Any]:
    opts = [correct, *distractors[:3]]
    opts.sort(key=lambda o: _h(f"benchmark_v4-mcq-{iid}-{o}"))
    choices = dict(zip("ABCD", opts, strict=True))
    answer = next(k for k, v in choices.items() if v == correct)
    return _item(stratum, iid, [], id=iid, category="fundamentals", domain=domain,
                 difficulty="intro", scorer="mcq", question=question, choices=choices,
                 answer=answer, tags=["fundamentals", *tags])


def _others(pool: list[str], correct: str, salt: str) -> list[str]:
    rest = sorted({p for p in pool if p != correct}, key=lambda p: _h(salt + p))
    return rest[:3]


def fundamentals_items(L: dict[str, Any]) -> list[dict[str, Any]]:
    items = []
    log = ls.load_log_ledger()
    ports = L["ports"]["entries"]
    pool = [f"{p}/{pr}" for _, p, pr, _ in S.MCQ_PORTS]
    for i, (name, port, proto, named) in enumerate(S.MCQ_PORTS, 1):
        if ports[f"{name}/{proto}"]["found"]:
            c = f"{port}/{proto}"
            items.append(_mcq("mcq-port", f"v4-fund-port-{i:02d}",
                              f"Which port does {named} use by default?", c,
                              _others(pool, c, f"port{i}"), ["port"]))
    eids = sorted(log["windows_events"])
    for i, (eid, what) in enumerate(S.MCQ_EVENTS, 1):
        items.append(_mcq("mcq-event", f"v4-fund-event-{i:02d}",
                          f"Which Windows Security event ID is logged when {what}?", eid,
                          _others(eids, eid, f"event{i}"), ["windows_event"], "blue_team"))
    descs = [d for _, d in S.MCQ_LOGON_TYPES]
    for i, (name, desc) in enumerate(S.MCQ_LOGON_TYPES, 1):
        n = log["logon_types"][name]
        items.append(_mcq("mcq-logon", f"v4-fund-logon-{i:02d}",
                          f"In a Windows logon event, what does Logon Type {n} mean?", desc,
                          _others(descs, desc, f"logon{i}"), ["logon_type"], "blue_team"))
    sdescs = [d for _, d in S.MCQ_NTSTATUS]
    for i, (name, desc) in enumerate(S.MCQ_NTSTATUS, 1):
        code = log["ntstatus"][name]
        items.append(_mcq("mcq-ntstatus", f"v4-fund-ntstatus-{i:02d}",
                          f"A failed-logon event (4625) shows the failure code {code}. What does "
                          "it mean?", desc, _others(sdescs, desc, f"nt{i}"), ["ntstatus"],
                          "blue_team"))
    epool = [c for _, c in S.MCQ_ETYPES] + S.ETYPE_DISTRACTORS
    for i, (name, cipher) in enumerate(S.MCQ_ETYPES, 1):
        items.append(_mcq("mcq-etype", f"v4-fund-etype-{i:02d}",
                          f"A Kerberos ticket's encryption type is {log['krb5_etypes'][name]}. "
                          "Which cipher is that?", cipher, _others(epool, cipher, f"et{i}"),
                          ["kerberos_etype"], "blue_team"))
    phrases = L["http"]["phrases"]
    for i, code in enumerate(S.MCQ_HTTP, 1):
        c = phrases[str(code)]
        items.append(_mcq("mcq-http", f"v4-fund-http-{i:02d}",
                          f"What does HTTP status {code} mean?", c,
                          _others(list(phrases.values()), c, f"http{i}"), ["http_status"]))
    hexes = L["digests"]["hex_chars"]
    lengths = ["32", "40", "56", "64", "96", "128"]
    for i, (name, label) in enumerate(S.MCQ_DIGESTS, 1):
        c = str(hexes[name])
        items.append(_mcq("mcq-digest", f"v4-fund-digest-{i:02d}",
                          f"How many hexadecimal characters long is a {label} digest?", c,
                          _others(lengths, c, f"dig{i}"), ["digest_length"]))
    return items


# ----------------------------------------------------------------------------------
# contamination, split, build
# ----------------------------------------------------------------------------------

def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _too_close(items: list[dict[str, Any]], others: list[dict[str, Any]]) -> dict[str, str]:
    """item id -> the record it is too close to (word-trigram Jaccard >= FUZZY_MAX), or an
    exact normalized match."""
    grams = [(o.get("id", "?"), word_ngrams(record_text(o)), normalize_text(record_text(o)))
             for o in others]
    out: dict[str, str] = {}
    for it in items:
        text = record_text(it)
        g, norm = word_ngrams(text), normalize_text(text)
        for oid, og, onorm in grams:
            if norm == onorm:
                out[it["id"]] = f"exact copy of {oid}"
                break
            union = len(g | og)
            if union and len(g & og) / union >= FUZZY_MAX:
                out[it["id"]] = f"similar to {oid}"
                break
    return out


def assign_splits(items: list[dict[str, Any]]) -> None:
    keys: dict[str, set[str]] = defaultdict(set)
    for it in items:
        keys[it["_stratum"]].add(it["_split_key"])
    test: set[tuple[str, str]] = set()
    for stratum, ks in keys.items():
        order = sorted(ks, key=lambda k: _h(f"benchmark_v4-split-{stratum}-{k}"))
        test |= {(stratum, k) for k in order[: math.ceil(TEST_FRACTION * len(order))]}
    for it in items:
        it["split"] = "test" if (it["_stratum"], it["_split_key"]) in test else "dev"


def build() -> tuple[list[dict[str, Any]], dict[str, str]]:
    L = json.loads(LEDGER.read_text(encoding="utf-8"))
    if bad := S.problems(L):
        raise ValueError(f"benchmark_v4 ledger has unverified entries: {bad}")
    training = _read_jsonl(TRAINING)
    train_text = "\n".join(m["content"] for r in training for m in r["messages"])
    other_rows = [r for p in OTHER_EVAL for r in _read_jsonl(p)]
    other_text = "\n".join(p.read_text(encoding="utf-8") for p in OTHER_EVAL)
    banned = train_text + "\n" + other_text
    banned_ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", banned))
    items = (hallucination_items(L, banned) + real_artifact_items(L) + false_premise_items(L)
             + attack_items(L, train_text, other_text) + log_items(banned_ips)
             + fundamentals_items(L))
    dropped: dict[str, str] = {}
    for it in items:
        for art in it["_artifacts"]:
            if artifact_present(banned, art):
                dropped[it["id"]] = f"artifact {art!r} occurs in training or another benchmark"
    close = _too_close([it for it in items if it["id"] not in dropped],
                       training_prompt_records(training) + other_rows)
    dropped |= close
    # a log scenario is kept or dropped as a pair
    pairs = {it["_split_key"] for it in items if it["id"] in dropped
             and it["_stratum"].startswith("log-")}
    for it in items:
        if it["_stratum"].startswith("log-") and it["_split_key"] in pairs:
            dropped.setdefault(it["id"], "its scenario's pair was dropped")
    kept = [it for it in items if it["id"] not in dropped]
    assign_splits(kept)
    ids = [it["id"] for it in kept]
    assert len(ids) == len(set(ids)), "duplicate ids"
    return kept, dropped


FIELD_ORDER = ["id", "schema_version", "category", "domain", "difficulty", "split", "scorer",
               "context", "evidence", "question", "choices", "answer", "required_all",
               "required_any", "forbidden", "whole_words", "tags", "source", "license", "provenance"]


def serialise(items: list[dict[str, Any]]) -> str:
    lines = []
    for it in items:
        row = {k: it[k] for k in FIELD_ORDER if it.get(k) is not None}
        BenchmarkItem(**row)
        lines.append(json.dumps(row, ensure_ascii=False))
    return "\n".join(lines) + "\n"


def main() -> int:
    items, dropped = build()
    OUT.write_text(serialise(items), encoding="utf-8")
    by: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for it in items:
        by[it["category"]][it["split"] == "test"] += 1
    print(f"wrote {OUT}: {len(items)} items "
          f"({sum(v[1] for v in by.values())} test / {sum(v[0] for v in by.values())} dev); "
          f"{len(dropped)} candidates dropped")
    for cat, (dev, test) in sorted(by.items()):
        print(f"  {cat:24s} test {test:3d}  dev {dev:3d}")
    for iid, why in sorted(dropped.items()):
        print(f"  dropped {iid}: {why}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
