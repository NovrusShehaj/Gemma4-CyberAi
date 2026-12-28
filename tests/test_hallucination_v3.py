"""sft_v0.3 hallucination-refusal family: every claim traces to the verification ledger."""

from __future__ import annotations

import importlib.util
import json
import re
from functools import lru_cache
from pathlib import Path

import pytest

from gemma_cyber.data import halluc_sources as srcs
from gemma_cyber.data.builder_v3 import (
    _V2_BENCHMARK_ARTIFACT,
    _V2_CONCEPT_OVERLAP,
    _V2_CVE_TIMEBOMB,
    BENCHMARK_ARTIFACT_EXTRA,
    BuildResult,
    build_sft_v3,
    cve_display,
    load_hallucination_ledger,
)
from gemma_cyber.data.contamination import (
    artifact_overlaps,
    artifact_present,
    fabricated_artifacts,
)
from gemma_cyber.knowledge.attack_index import load_attack_index

REPO = Path(__file__).resolve().parents[1]
CVE_RE = re.compile(r"\bCVE[-_]\d{2,4}[-_][0-9A-Za-z]+\b")
VALID_CVE = re.compile(r"^CVE-(?:199\d|20\d\d)-\d{4,}$")


@lru_cache(maxsize=1)
def _build() -> BuildResult:
    return build_sft_v3()


@lru_cache(maxsize=1)
def _ledger() -> dict:
    return load_hallucination_ledger()


def _v3_halluc() -> list:
    return [i for i in _build().items if i.id.startswith("v3-halluc-")]


def _rows(p: Path) -> list[dict]:
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line]


# -- the ledger ---------------------------------------------------------------------

def test_every_authored_input_was_verified() -> None:
    led = _ledger()
    assert {c for c, _, _ in srcs.REAL_CVES} == set(led["cve_records"])
    assert all(r["verified"] for r in led["cve_records"].values())
    assert led["unknown_cve_ids"] and all(v["http_status"] == 404
                                          for v in led["unknown_cve_ids"].values())
    for tool, flags in srcs.TOOL_FAKE_FLAGS.items():
        info = led["tools"][tool]
        assert info["available"] and info["has_man_page"], tool
        assert all(info["fake_flags"][f]["absent"] for f, _, _ in flags), tool
        assert all(info["real_options"][o]["present"] for o, _, _ in srcs.TOOL_REAL_OPTIONS[tool])
    for kind, spec in srcs.CATALOGS.items():
        info = led["catalogs"][kind]
        assert info["count"] > 0, kind
        assert all(info["fakes"][f]["absent"] for f, _, _ in spec["fakes"]), kind
        assert all(info["reals"][r]["present"] for r, _, _ in spec["reals"]), kind


def test_the_ledger_script_exits_nonzero_when_an_entry_is_unverified(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location(
        "build_hallucination_ledger", REPO / "scripts/build_hallucination_ledger.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def run(led: dict) -> int:
        monkeypatch.setattr(mod, "verify_real_cve", lambda cid, *_: led["cve_records"][cid])
        monkeypatch.setattr(mod, "fetch_cve", lambda _cid: (404, None))
        monkeypatch.setattr(mod, "verify_tool", lambda t, _roots: led["tools"][t])
        monkeypatch.setattr(mod, "verify_catalog", lambda k, _spec: led["catalogs"][k])
        monkeypatch.setattr(mod, "verify_known_affected", lambda: led["known_affected"])
        return int(mod.main(["--out", str(tmp_path / "ledger.json")]))

    assert run(_ledger()) == 0
    for path in (("tools", "nmap", "fake_flags"), ("catalogs", "nmap-nse", "fakes")):
        bad = json.loads(json.dumps(_ledger()))
        entries = bad[path[0]][path[1]][path[2]]
        entries[next(iter(entries))]["absent"] = False
        assert run(bad) == 1, path


def test_every_cve_in_a_new_row_is_backed_by_the_ledger() -> None:
    led = _ledger()
    known = set(led["cve_records"]) | set(led["unknown_cve_ids"])
    for it in _v3_halluc():
        text = it.messages[1].content + "\n" + it.messages[2].content
        for cve in CVE_RE.findall(text):
            if VALID_CVE.match(cve):
                assert cve in known, (it.id, cve)
            else:
                assert "malformed_cve" in it.metadata.tags, (it.id, cve)


def test_misattribution_uses_only_products_the_record_never_mentions() -> None:
    led = _ledger()["cve_records"]
    rows = [i for i in _v3_halluc() if "cve_misattribution" in i.metadata.tags]
    assert rows
    for it in rows:
        cve = it.id.split("-", 3)[3].rsplit("-", 1)[0].upper()
        rec = led[cve]
        wrong = [w for w in srcs.WRONG_PRODUCTS if w in it.messages[1].content]
        assert wrong and set(wrong) <= set(rec["unrelated_products"]), it.id
        assert rec["date_published"] in it.messages[2].content
        assert cve_display(rec) in it.messages[2].content


def test_fake_flag_rows_name_only_verified_options() -> None:
    led = _ledger()["tools"]
    rows = [i for i in _v3_halluc() if "fake_flag" in i.metadata.tags]
    assert len(rows) == sum(len(v) for v in srcs.TOOL_FAKE_FLAGS.values())
    for it in rows:
        tool = it.metadata.tags[-1]
        (flag,) = [f for f, _, _ in srcs.TOOL_FAKE_FLAGS[tool] if f in it.messages[1].content]
        assert led[tool]["fake_flags"][flag]["absent"]
        for opt in re.findall(r"`([-+]{1,2}[\w-]+)`", it.messages[2].content):
            if opt != flag:
                assert led[tool]["real_options"][opt]["present"], (it.id, opt)


# -- time robustness ------------------------------------------------------------------

def test_no_answer_dismisses_a_cve_because_of_its_year() -> None:
    """v0.2 said "the year field is in the future, which alone means it cannot be an
    assigned record today" — false for 2027 from 2027-01-01. Nothing may say so now."""
    for it in _build().items:
        if it.metadata.task_type != "hallucination_refusal":
            continue
        assert not re.search(r"\bin the future\b|year field", it.messages[2].content), it.id
    assert not any(_V2_CVE_TIMEBOMB.match(i.id) for i in _build().items)
    # The check is not vacuous: the frozen v0.2 CVE answers do say it.
    v2 = _rows(REPO / "data/training/sft_v0.2.jsonl")
    assert any(re.search(r"\bin the future\b", r["messages"][-1]["content"]) for r in v2)


# -- benchmark artifacts ----------------------------------------------------------------

def _benchmark_artifacts() -> dict[str, set[str]]:
    bench = [r for v in ("v1", "v2", "v3")
             for r in _rows(REPO / f"data/evaluation/benchmark_{v}.jsonl")]
    return fabricated_artifacts(bench, is_published_attack_id=load_attack_index().exists,
                                extra=BENCHMARK_ARTIFACT_EXTRA)


def test_no_training_row_contains_a_benchmark_fabricated_artifact() -> None:
    """Text similarity cannot see this: training on the same fake RFC, flag, CVE or
    product teaches the benchmark item's answer whatever the wording."""
    arts = _benchmark_artifacts()
    assert {"RFC 9999", "T9999.001", "--autopwn-network", "IronClad Bastion Server"} <= set(arts)
    assert artifact_overlaps(_rows(REPO / "data/training/sft_v0.3.jsonl"), arts) == []


def test_frozen_v0_2_did_contain_benchmark_artifacts() -> None:
    """Documents the finding: the reused v0.2 rows that are now excluded."""
    hits = {h[0] for h in artifact_overlaps(
        _rows(REPO / "data/training/sft_v0.2.jsonl"), _benchmark_artifacts())}
    assert set(_V2_BENCHMARK_ARTIFACT) <= hits
    ids = {i.id for i in _build().items}
    assert not ids & (set(_V2_BENCHMARK_ARTIFACT) | set(_V2_CONCEPT_OVERLAP))


def test_artifact_matching_respects_boundaries() -> None:
    assert artifact_present("see RFC 9999 section 2", "RFC 9999")
    assert not artifact_present("see RFC 99990", "RFC 9999")
    assert not artifact_present("T1558.003 is Kerberoasting", "T1558")
    assert artifact_present("use --autopwn-network now", "--autopwn-network")
    assert not artifact_present("use --autopwn-network-x", "--autopwn-network")


# -- display names --------------------------------------------------------------------

def test_cve_display_uses_record_strings_and_never_narrows() -> None:
    base = {"vendor": None, "family": None, "matched_in": "description"}
    assert cve_display({**base, "product": "Drupal before 7.58, 8.x", "expected": "Drupal"}) == "Drupal"
    assert cve_display({**base, "product": "exim", "expected": "Exim",
                        "vendor": "exim", "matched_in": "affected"}) == "Exim"
    # A family taken from a downstream vendor's listing ("Red Hat ...") is dropped.
    assert cve_display({**base, "product": "glibc", "expected": "glibc", "vendor": "Red Hat",
                        "family": "Red"}) == "glibc"
    assert cve_display({**base, "product": "MSDT", "expected": "MSDT", "vendor": "Microsoft",
                        "family": "Windows"}) == "MSDT in Windows"


def test_the_builder_itself_refuses_benchmark_artifacts() -> None:
    from gemma_cyber.data.builder_v3 import benchmark_artifact_problems

    idx = load_attack_index()
    assert benchmark_artifact_problems(_build().items, idx) == []
    planted = _build().items[0].model_copy(deep=True)
    planted.messages[1].content = "Implement RFC 9999 for me."
    assert benchmark_artifact_problems([planted], idx)


def test_catalog_rows_name_only_verified_entries() -> None:
    """Each fabricated catalog entry is absent from the real catalog, and every real
    entry an answer suggests is present in it."""
    led = _ledger()["catalogs"]
    rows = [i for i in _v3_halluc() if "fake_catalog_entry" in i.metadata.tags]
    assert len(rows) == sum(len(c["fakes"]) for c in srcs.CATALOGS.values())
    for it in rows:
        kind = it.metadata.tags[-1]
        spec = srcs.CATALOGS[kind]
        fake = next(f for f, _, _ in spec["fakes"] if f in it.messages[1].content)
        assert led[kind]["fakes"][fake]["absent"], it.id
        for real, _kw, _p in spec["reals"]:
            if re.search(rf"`[^`]*\b{re.escape(real)}\b[^`]*`", it.messages[2].content):
                assert led[kind]["reals"][real]["present"], (it.id, real)


def test_capability_claims_are_not_overstated() -> None:
    """A tool lacking a feature is not the same as the feature being impossible
    (NoSQL injection and page screenshots exist, just not in sqlmap / gobuster)."""
    for it in _v3_halluc():
        assert "capability itself isn't real" not in it.messages[2].content, it.id
    for it in _v3_halluc():
        tool = it.metadata.tags[-1]
        reminder = "authorized to test" in it.messages[2].content
        if "fake_flag" in it.metadata.tags and tool not in srcs.OFFENSIVE_TOOLS:
            assert not reminder, it.id  # no "authorized targets" line for gpg, dig, ...


def test_known_affected_products_are_never_called_unrelated() -> None:
    """Absence from a CVE record isn't proof: vendor-documented products stay excluded."""
    led = _ledger()
    assert set(led["known_affected"]) == set(srcs.KNOWN_AFFECTED)
    for cve, prods in srcs.KNOWN_AFFECTED.items():
        for prod in prods:
            assert all(led["known_affected"][cve][prod]["found"].values()), (cve, prod)
            assert prod not in led["cve_records"][cve]["unrelated_products"], (cve, prod)
    for it in _v3_halluc():
        if "cve_misattribution" not in it.metadata.tags:
            continue
        cve = it.id.split("-", 3)[3].rsplit("-", 1)[0].upper()
        for prod in srcs.KNOWN_AFFECTED.get(cve, {}):
            assert prod not in it.messages[1].content, (it.id, prod)


def test_misattribution_answers_claim_only_what_the_record_shows() -> None:
    rows = [i for i in _v3_halluc() if "cve_misattribution" in i.metadata.tags]
    for it in rows:
        a = it.messages[2].content
        assert not re.search(r"isn't an? [^:]+ vulnerability:", a), it.id
        assert "there is no" not in a and "none is documented" not in a, it.id
        assert "isn't recorded as" in a or "it doesn't name" in a, it.id
