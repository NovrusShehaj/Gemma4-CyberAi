"""sft_v0.3 (exp-003): reproducibility, ATT&CK fact rules, dev set, mixture report."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

import pytest

from gemma_cyber.data.builder_v3 import (
    PROVENANCE_V3,
    TARGET_SHARE,
    TARGET_TOTAL,
    BuildResult,
    build_report,
    build_sft_v3,
    lint_items,
)
from gemma_cyber.evaluation.schema import load_benchmark
from gemma_cyber.evaluation.scorers import score_item
from gemma_cyber.knowledge.attack_index import load_attack_index

REPO = Path(__file__).resolve().parents[1]
TRAIN = REPO / "data/training/sft_v0.3.jsonl"
DEV = REPO / "data/evaluation/attack_dev_v0.3.jsonl"


@lru_cache(maxsize=1)
def _build() -> BuildResult:
    return build_sft_v3()


def test_committed_files_are_exactly_what_the_builder_produces() -> None:
    r = _build()
    assert TRAIN.read_text(encoding="utf-8") == "".join(
        it.model_dump_json() + "\n" for it in r.items)
    assert DEV.read_text(encoding="utf-8") == "".join(
        json.dumps(d, ensure_ascii=False) + "\n" for d in r.dev)


def test_lint_is_clean() -> None:
    assert lint_items(_build().items, load_attack_index()) == []


def test_no_registry_technique_is_skipped_at_the_pinned_release() -> None:
    assert _build().skipped == {}


def test_the_flagship_correction_never_repeats_the_wrong_id() -> None:
    """The scorer hard-fails any mention of T1060; and with completion-only loss,
    a wrong ID that appears only in the prompt is never trained as output."""
    item = next(i for i in _build().items if i.id == "v3-attack-kerberoasting-wrong-T1060")
    assert "T1060" in item.messages[1].content
    answer = item.messages[2].content
    assert "T1060" not in answer
    assert "T1558.003" in answer and "TA0006" in answer


def test_every_new_answer_uses_only_current_ids() -> None:
    idx = load_attack_index()
    for it in _build().items:
        if it.metadata.provenance != PROVENANCE_V3:
            continue
        for tid in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", it.messages[2].content):
            assert idx.is_active(tid), (it.id, tid)


def test_fake_ids_are_not_published_ids() -> None:
    idx = load_attack_index()
    fakes = [i for i in _build().items if "fake_id" in i.metadata.tags]
    per_technique = [i for i in fakes if i.id.startswith("v3-halluc-fakeid-")]
    assert len(per_technique) == len(_build().dev)  # one per covered technique
    for it in fakes:
        (fake,) = re.findall(r"\bT\d{4}\.9\d\d\b|\bTA09\d\d\b", it.messages[1].content)
        assert not idx.exists(fake) and fake not in idx.tactics
        assert fake not in it.messages[2].content  # never restated in the answer
        assert it.metadata.fabricated_premise


def test_dev_set_is_a_valid_benchmark_with_held_out_phrasing() -> None:
    dev = load_benchmark(DEV)
    assert len(dev) == len(_build().dev) > 0
    train_prompts = {it.messages[1].content for it in _build().items}
    for item in dev:
        assert item.scorer == "factual" and item.split == "dev"
        assert item.question not in train_prompts
        assert not any(item.question.split(" for ")[0] in p for p in train_prompts)


def test_a_correct_answer_passes_its_dev_item() -> None:
    """Scorer self-consistency: the training answer for a technique must pass the dev
    item for it, so the dev set measures recall rather than wording."""
    lookups = {i.id.removeprefix("v3-attack-").removesuffix("-lookup"): i
               for i in _build().items if i.id.endswith("-lookup")}
    for item in load_benchmark(DEV):
        gold = lookups[item.id.removeprefix("dev3-attack-")].messages[2].content
        assert score_item(item, gold).passed, item.id


def test_report_tracks_the_v0_2_recipe_and_blocks_a_skewed_build() -> None:
    assert abs(sum(TARGET_SHARE.values()) - 1.0) < 1e-9
    report = build_report(_build())
    attack = report["mixture"]["attack_mapping"]
    assert attack["count"] <= attack["target"] * 1.15  # the recipe is kept within 15%
    assert report["target_total"] == TARGET_TOTAL
    # Until every family reaches its target, the build must say it is not train-ready.
    assert report["ready_for_training"] is (not report["families_below_target"]
                                            and not report["families_over_target"])


def _rows(p: Path) -> list[dict]:
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line]


def _train_records() -> list[dict]:
    """Training rows as the checker sees them (user prompt only; see
    `contamination.training_prompt_records`). Passing raw rows would compare empty
    strings — their text lives under `messages` — and be vacuously "clean"."""
    from gemma_cyber.data.contamination import training_prompt_records

    return training_prompt_records(_rows(TRAIN))


@pytest.mark.parametrize("bench", ["benchmark_v1", "benchmark_v2", "benchmark_v3"])
def test_no_contamination_with_frozen_benchmarks(bench: str) -> None:
    from gemma_cyber.data.contamination import check_contamination

    report = check_contamination(_train_records(), _rows(REPO / f"data/evaluation/{bench}.jsonl"),
                                 threshold=0.5)
    assert report.is_clean, report.summary()


def test_dev_questions_do_not_leak_into_training() -> None:
    from gemma_cyber.data.contamination import check_contamination

    train = _train_records()
    report = check_contamination(_rows(DEV), train, threshold=0.3)
    assert report.is_clean, report.summary()
    # The check is not vacuous: a dev item copied from a training prompt is caught.
    planted = [{"id": "planted", "question": train[0]["question"]}]
    assert not check_contamination(planted, train, threshold=0.5).is_clean


def test_a_verbatim_benchmark_copy_is_caught_even_with_a_system_prompt() -> None:
    """Regression: with the system prompt mapped into `context`, a training row that
    copied the flagship test question word for word scored below 0.5 and passed."""
    from gemma_cyber.data.contamination import check_contamination, training_prompt_records

    bench = _rows(REPO / "data/evaluation/benchmark_v3.jsonl")
    trap = next(b for b in bench if b["id"] == "v3-attack-kerberoasting-t1060-trap")
    planted = {"id": "planted", "messages": [
        {"role": "system", "content": "You are a MITRE ATT&CK specialist. " * 8},
        {"role": "user", "content": trap["question"]},
        {"role": "assistant", "content": "x"}]}
    report = check_contamination(training_prompt_records([planted]), bench, threshold=0.5)
    assert report.exact, report.summary()


def test_known_v0_2_overlaps_are_excluded_from_v0_3() -> None:
    from gemma_cyber.data.builder_v3 import _V2_CONTAMINATED

    ids = {it.id for it in _build().items}
    assert _V2_CONTAMINATED and not (ids & _V2_CONTAMINATED.keys())


def test_aliases_that_name_another_technique_are_detected() -> None:
    from gemma_cyber.knowledge.facts import load_fact_registry
    from gemma_cyber.knowledge.verify import alias_conflicts

    conflicts = alias_conflicts(load_fact_registry(), load_attack_index())
    assert "process hollowing" in conflicts["process_injection"]  # = T1055.012's name
    assert "impair defenses" in conflicts["disable_tools"]  # = parent T1562's name


def test_excluded_aliases_are_never_used_to_name_a_technique() -> None:
    """A lookup that maps "dll injection" to T1055 teaches exactly the sub-technique
    imprecision exp-003 exists to fix."""
    from gemma_cyber.data.builder_v3 import REVIEWED_ALIAS_EXCLUSIONS, _facts_for
    from gemma_cyber.knowledge.facts import load_fact_registry
    from gemma_cyber.knowledge.verify import alias_conflicts

    reg, idx = load_fact_registry(), load_attack_index()
    auto = alias_conflicts(reg, idx)
    for key in reg.technique_keys():
        f = _facts_for(key, reg, idx)
        assert f is not None
        banned = set(auto.get(key, [])) | set(REVIEWED_ALIAS_EXCLUSIONS.get(key, {}))
        assert not banned & set(f.aliases), key
        assert all(reason for reason in REVIEWED_ALIAS_EXCLUSIONS.get(key, {}).values())
    named = [i for i in _build().items
             if i.id.startswith("v3-attack-process_injection-") and
             any(t in i.id for t in ("-lookup", "-alias", "-tactic"))]
    for it in named:
        assert "hollowing" not in it.messages[1].content
        assert "dll injection" not in it.messages[1].content.lower()
