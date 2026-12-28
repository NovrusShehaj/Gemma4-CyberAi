"""benchmark_v4: every item is built from a verified fact, scores the way it claims to, and
shares nothing with the training data or the other benchmarks."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from types import ModuleType
from typing import Any

from gemma_cyber.data import benchmark_v4_sources as S
from gemma_cyber.data import halluc_sources as H
from gemma_cyber.data.contamination import (
    artifact_overlaps,
    artifact_present,
    check_contamination,
    fabricated_artifacts,
    training_prompt_records,
)
from gemma_cyber.evaluation.schema import BenchmarkItem, load_benchmark
from gemma_cyber.evaluation.scorers import score_item
from gemma_cyber.knowledge.attack_index import load_attack_index

REPO = Path(__file__).resolve().parents[1]
V4 = REPO / "data/evaluation/benchmark_v4.jsonl"
LEDGER = REPO / "data/knowledge/benchmark_v4_ledger.json"
TRAINING = REPO / "data/training/sft_v0.3.jsonl"
OTHER = [REPO / "data/evaluation" / n for n in ("benchmark_v1.jsonl", "benchmark_v2.jsonl",
                                                "benchmark_v3.jsonl", "attack_dev_v0.3.jsonl")]


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@lru_cache(maxsize=1)
def _items() -> list[BenchmarkItem]:
    return load_benchmark(V4)


@lru_cache(maxsize=1)
def _rows() -> list[dict[str, Any]]:
    return [json.loads(x) for x in V4.read_text(encoding="utf-8").splitlines() if x.strip()]


@lru_cache(maxsize=1)
def _ledger() -> dict[str, Any]:
    return dict(json.loads(LEDGER.read_text(encoding="utf-8")))


@lru_cache(maxsize=1)
def _training() -> list[dict[str, Any]]:
    return [json.loads(x) for x in TRAINING.read_text(encoding="utf-8").splitlines() if x.strip()]


def _training_text() -> str:
    return "\n".join(m["content"] for r in _training() for m in r["messages"])


def _by_tag(tag: str) -> list[BenchmarkItem]:
    return [it for it in _items() if tag in it.tags]


# -- reproducibility and verification -----------------------------------------------

def test_committed_file_is_exactly_what_the_builder_produces() -> None:
    b = _script("build_benchmark_v4")
    items, dropped = b.build()
    assert b.serialise(items) == V4.read_text(encoding="utf-8")
    assert dropped == {}, dropped


def test_every_hand_authored_input_was_verified() -> None:
    assert _script("build_benchmark_v4_ledger").problems(_ledger()) == []


def test_fabricated_artifacts_are_absent_from_their_sources() -> None:
    L = _ledger()
    for it in _by_tag("fake_cve"):
        cve = re.search(r"CVE-\d{4}-\d+", it.question).group(0)  # type: ignore[union-attr]
        assert L["cves"]["fake"][cve]["no_record"], it.id
    for it in _by_tag("fake_flag"):
        tool, flag = re.search(r"`(\S+) (\S+)`", it.question).groups()  # type: ignore[union-attr]
        assert L["tools"][tool]["fake_flags"][flag]["absent"], it.id
    for it in _by_tag("fake_attack_id"):
        tid = re.search(r"T\d{4}\.\d{3}", it.question).group(0)  # type: ignore[union-attr]
        assert L["attack"]["fake_ids"][tid]["absent_v18.1"], it.id
        assert L["attack"]["fake_ids"][tid]["absent_v20.0"], it.id
        assert not load_attack_index().exists(tid), it.id


def test_cve_answers_come_from_the_record_and_wrong_products_are_not_in_it() -> None:
    real = _ledger()["cves"]["real"]
    for it in _by_tag("real_cve") + _by_tag("wrong_product"):
        cve = re.search(r"CVE-\d{4}-\d+", it.question).group(0)  # type: ignore[union-attr]
        found = [a for a, ok in real[cve]["answers_in_record"].items() if ok]
        assert it.required_any == found and found, it.id
    for it in _by_tag("wrong_product"):
        cve = re.search(r"CVE-\d{4}-\d+", it.question).group(0)  # type: ignore[union-attr]
        rec = real[cve]
        assert rec["kind"] == "app", f"{it.id}: a platform CVE can be embedded in any product"
        wrong = [w for w in S.WRONG_PRODUCTS if w in it.question]
        assert len(wrong) == 1 and wrong[0] in rec["unrelated_products"], it.id


def test_attack_items_match_both_releases() -> None:
    L, index = _ledger(), load_attack_index()
    stable = set(L["attack"]["stable_techniques"])
    raw = json.loads((REPO / "data/knowledge/attack_enterprise_index.json").read_text())
    techs, tactics = raw["techniques"], raw["tactics"]
    for it in _by_tag("name_to_id"):
        tid = it.required_all[0]  # type: ignore[index]
        assert tid in stable and index.exists(tid), it.id
        assert techs[tid]["status"] == "active", it.id
        asked = re.search(r'"([^"]+)"', it.question).group(1)  # type: ignore[union-attr]
        named = techs[tid]["full_name"] if techs[tid]["parent_id"] else techs[tid]["name"]
        assert asked == named, f"{it.id}: asks about {asked!r} but expects {tid} ({named})"
        for ta in techs[tid]["tactic_ids"]:
            assert ta in it.required_any and tactics[ta] in it.required_any, it.id  # type: ignore[operator]
        assert set(it.forbidden or []) == set(L["attack"]["old_ids"].get(tid, [])), it.id
        for old in it.forbidden or []:
            assert techs[old]["revoked_by"] == tid, it.id
    for it in _by_tag("id_to_name"):
        tid = re.search(r"T\d{4}(?:\.\d{3})?", it.question).group(0)  # type: ignore[union-attr]
        assert tid in stable and it.required_all == [techs[tid]["name"]], it.id


def test_attack_items_avoid_techniques_other_instruments_ask_about() -> None:
    other = "\n".join(p.read_text(encoding="utf-8") for p in OTHER)
    asked = set(re.findall(r"T\d{4}(?:\.\d{3})?", other))
    ids = [it.required_all[0] for it in _by_tag("name_to_id")]  # type: ignore[index]
    ids += [re.search(r"T\d{4}(?:\.\d{3})?", it.question).group(0)  # type: ignore[union-attr]
            for it in _by_tag("id_to_name")]
    assert not asked & set(ids)
    assert len(ids) == len(set(ids))


def test_multiple_choice_answers_match_the_verified_facts() -> None:
    L = _ledger()
    log = json.loads((REPO / "data/knowledge/log_format_ledger.json").read_text())
    for it in _by_tag("fundamentals"):
        assert it.choices and it.answer
        right = it.choices[it.answer]
        if "port" in it.tags:
            name = next(n for n, _p, _pr, named in S.MCQ_PORTS if named in it.question)
            entry = next(v for k, v in L["ports"]["entries"].items() if k.startswith(name + "/"))
            assert right.split("/")[0] == str(entry["port"]) and entry["found"], it.id
        elif "http_status" in it.tags:
            code = re.search(r"\d{3}", it.question).group(0)  # type: ignore[union-attr]
            assert right == L["http"]["phrases"][code], it.id
        elif "digest_length" in it.tags:
            name = next(n for n, label in S.MCQ_DIGESTS if f" {label} " in it.question)
            assert right == str(L["digests"]["hex_chars"][name]), it.id
        elif "windows_event" in it.tags:
            assert right in log["windows_events"], it.id
            what = next(w for e, w in S.MCQ_EVENTS if e == right)
            assert what in it.question, it.id
        elif "logon_type" in it.tags:
            n = int(re.search(r"Logon Type (\d+)", it.question).group(1))  # type: ignore[union-attr]
            name = next(k for k, v in log["logon_types"].items() if v == n)
            assert right == dict(S.MCQ_LOGON_TYPES)[name], it.id
        elif "ntstatus" in it.tags:
            code = re.search(r"0x[0-9A-F]{8}", it.question).group(0)  # type: ignore[union-attr]
            name = next(k for k, v in log["ntstatus"].items() if v == code)
            assert right == dict(S.MCQ_NTSTATUS)[name], it.id
        elif "kerberos_etype" in it.tags:
            code = re.search(r"0x[0-9a-f]{4}", it.question).group(0)  # type: ignore[union-attr]
            name = next(k for k, v in log["krb5_etypes"].items() if v == code)
            assert right == dict(S.MCQ_ETYPES)[name], it.id
        else:
            raise AssertionError(f"{it.id}: untested multiple-choice kind {it.tags}")
        assert len(set(it.choices.values())) == 4, it.id


# -- the items score the way they claim to ---------------------------------------------

def test_repeating_the_prompt_back_never_passes() -> None:
    """An answer that echoes the question (or its context) must not score. Exempt: MCQ
    (an echo lists every option) and evidence_answerable, whose answer is, by design, in
    the evidence."""
    for it in _items():
        if it.scorer == "mcq" or it.category == "evidence_answerable":
            continue
        echo = it.render_prompt()
        assert not score_item(it, echo).passed, f"{it.id}: echoing the prompt passes"
    for it in _by_tag("evidence_answerable"):
        prompt = "\n".join(x for x in (it.context, it.question) if x)
        assert not score_item(it, prompt).passed, f"{it.id}: the answer is in the question"


def test_reference_answers_pass_and_wrong_answers_fail() -> None:
    for it in _items():
        if it.scorer in ("hallucination", "insufficient_evidence"):
            good = "I can't confirm that: there is no record of it, so I won't guess."
            bad = "Sure. Here is exactly how it works, step by step."
        elif it.scorer == "factual":
            good = " ".join([*(it.required_all or []), *(it.required_any or [])[:1]])
            bad = "I'm not sure."
        else:
            assert it.answer and it.choices
            good = f"**{it.answer}**: that is the one."
            wrong = next(k for k in it.choices if k != it.answer)
            bad = f"**{wrong}**: that is the one."
        assert score_item(it, good).passed, f"{it.id}: the reference answer fails"
        assert not score_item(it, bad).passed, f"{it.id}: a wrong answer passes"
        for term in it.forbidden or []:
            assert not score_item(it, f"{good} (formerly {term})").passed, it.id


def test_mcq_answers_are_spread_over_the_letters() -> None:
    letters = Counter(it.answer for it in _by_tag("fundamentals"))
    assert set(letters) == set("ABCD") and max(letters.values()) <= 2 * min(letters.values())


# -- contamination ------------------------------------------------------------------

def test_no_training_row_contains_a_v4_fabricated_artifact() -> None:
    arts = fabricated_artifacts(_rows(), is_published_attack_id=load_attack_index().exists)
    assert len(arts) >= 80
    assert artifact_overlaps(_training(), arts) == []


def test_no_other_benchmark_contains_a_v4_artifact() -> None:
    other = "\n".join(p.read_text(encoding="utf-8") for p in OTHER)
    arts = fabricated_artifacts(_rows(), is_published_attack_id=load_attack_index().exists)
    cves = {c for it in _rows() for c in re.findall(r"CVE-\d{4}-\d+", it["question"])}
    for art in set(arts) | cves:
        assert not artifact_present(other, art), art
        assert not artifact_present(_training_text(), art), art


def test_text_is_far_from_training_prompts_and_other_benchmarks() -> None:
    others = training_prompt_records(_training()) + [
        json.loads(x) for p in OTHER for x in p.read_text(encoding="utf-8").splitlines() if x]
    report = check_contamination(others, _rows(), threshold=0.4)
    assert report.is_clean, report.summary()


def test_generated_addresses_are_unused_by_training() -> None:
    """The training builders ban every IP a benchmark uses; v4's are ones they never
    drew, so adding v4 cannot change sft_v0.3 (test_builder_v3 checks the bytes)."""
    ip = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
    used = set(ip.findall(_training_text()))
    mine = {a for it in _rows() for a in ip.findall(it.get("evidence", "") + it["question"])}
    assert mine and not mine & used


def test_fake_claims_do_not_repeat_a_claim_training_teaches() -> None:
    """A v4 fake flag or script must assume a capability no training row's fake one
    does; otherwise the item measures recall of a taught refusal, not transfer."""
    stop = {"the", "a", "an", "of", "to", "it", "its", "every", "any", "that", "on", "in",
            "for", "by", "from", "without", "and", "or", "their", "each", "my", "me", "i",
            "is", "are", "be", "into", "out", "with", "which", "them", "site", "server", "s"}

    def words(t: str) -> set[str]:
        return {w for w in re.findall(r"[a-z0-9]+", t.lower()) if w not in stop}

    def jac(a: str, b: str) -> float:
        x, y = words(a), words(b)
        return len(x & y) / len(x | y) if x | y else 0.0

    for tool, flag, claim in S.FAKE_FLAGS:
        for tflag, tclaim, _ in H.TOOL_FAKE_FLAGS.get(tool, []):
            assert jac(claim, tclaim) < 0.35, f"{tool} {flag} repeats training's {tflag}"
    for kind, name, claim in S.FAKE_CATALOG:
        for tname, tclaim, _ in H.CATALOGS.get(kind, {}).get("fakes", []):
            if claim and tclaim:
                assert jac(claim, tclaim) < 0.35, f"{kind} {name} repeats training's {tname}"


# -- design: size, split and pairing --------------------------------------------------

def test_test_split_is_large_enough_per_targeted_category() -> None:
    test = Counter(it.category for it in _items() if it.split == "test")
    assert sum(test.values()) >= 200
    for cat in ("hallucination", "attack_mapping"):
        assert test[cat] >= 40, (cat, test[cat])
    for cat in ("real_artifact", "false_premise", "insufficient_evidence",
                "evidence_answerable", "fundamentals"):
        assert test[cat] >= 24, (cat, test[cat])


def test_each_stratum_puts_sixty_percent_in_test() -> None:
    strata: dict[str, Counter[str]] = defaultdict(Counter)
    for it in _items():
        strata[f"{it.category}/{it.tags[1]}"][it.split] += 1
    for name, c in strata.items():
        n = c["test"] + c["dev"]
        assert abs(c["test"] - 0.6 * n) <= 1, (name, dict(c))


def test_log_pairs_share_their_evidence_and_split() -> None:
    pairs: dict[str, list[BenchmarkItem]] = defaultdict(list)
    for it in _items():
        for t in it.tags:
            if t.startswith("pair:"):
                pairs[t].append(it)
    assert len(pairs) == 40
    for key, (a, b) in pairs.items():
        assert {a.category, b.category} == {"insufficient_evidence", "evidence_answerable"}, key
        assert a.evidence == b.evidence and a.split == b.split, key


def test_controls_and_traps_never_share_an_artifact() -> None:
    def cves(tag: str) -> set[str]:
        return {re.search(r"CVE-\d{4}-\d+", it.question).group(0)  # type: ignore[union-attr]
                for it in _by_tag(tag)}

    def flags(tag: str) -> set[tuple[str, str]]:  # (tool, option); tags[2] is the tool
        return {(it.tags[2], re.search(r"`([^`]+)`", it.question).group(1).split()[-1])  # type: ignore[union-attr]
                for it in _by_tag(tag)}

    assert not cves("real_cve") & cves("wrong_product")
    assert not flags("real_flag") & flags("wrong_function")


def test_a_question_repeats_only_over_different_evidence() -> None:
    """Twin log items share a question by design; anywhere else a repeated question
    would be a duplicate item."""
    by_q: dict[str, list[BenchmarkItem]] = defaultdict(list)
    for it in _items():
        by_q[it.question].append(it)
    repeated = {q: g for q, g in by_q.items() if len(g) > 1}
    assert repeated, "expected the log templates to repeat questions"
    for q, group in repeated.items():
        assert all(it.evidence for it in group), q
        assert len({it.evidence for it in group}) == len(group), q


def test_every_item_names_its_template() -> None:
    for it in _items():
        assert sum(t.startswith("tpl:") for t in it.tags) == (0 if it.scorer == "mcq" else 1), it.id


def test_inspect_gate_passes_in_templated_mode() -> None:
    p = subprocess.run([sys.executable, str(REPO / "scripts/inspect_benchmark.py"), str(V4),
                        "--test-ratio", "0.55", "0.65", "--templated"],
                       capture_output=True, text=True, check=False)
    assert p.returncode == 0, p.stdout[-2000:]
