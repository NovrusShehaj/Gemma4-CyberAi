"""The offline MITRE ATT&CK index, and the registry check built on it."""

from __future__ import annotations

from gemma_cyber.knowledge.attack_index import AttackIndex, index_from_stix, load_attack_index
from gemma_cyber.knowledge.facts import load_fact_registry
from gemma_cyber.knowledge.verify import verify_registry


def _ap(stix_id: str, ext: str, name: str, phases: list[str], **extra) -> dict:
    return {
        "type": "attack-pattern", "id": stix_id, "name": name, "modified": "2025-01-01",
        "external_references": [{"source_name": "mitre-attack", "external_id": ext}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
        **extra,
    }


def _tiny_bundle() -> dict:
    return {"objects": [
        {"type": "marking-definition", "id": "m1",
         "definition": {"statement": "Copyright 2015-2026, The MITRE Corporation."}},
        {"type": "x-mitre-tactic", "id": "x1", "name": "Credential Access",
         "x_mitre_shortname": "credential-access",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0006"}]},
        {"type": "x-mitre-tactic", "id": "x2", "name": "Persistence",
         "x_mitre_shortname": "persistence",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0003"}]},
        _ap("a1", "T1558", "Steal or Forge Kerberos Tickets", ["credential-access"]),
        _ap("a2", "T1558.003", "Kerberoasting", ["credential-access"]),
        _ap("a3", "T1558.004", "AS-REP Roasting", ["credential-access"]),
        _ap("a4", "T1060", "Registry Run Keys / Startup Folder", ["persistence"], revoked=True),
        _ap("a5", "T1547.001", "Registry Run Keys / Startup Folder", ["persistence"]),
        _ap("a6", "T1099", "Old Thing", ["persistence"], x_mitre_deprecated=True),
        {"type": "relationship", "id": "r1", "relationship_type": "revoked-by",
         "source_ref": "a4", "target_ref": "a5"},
    ]}


def _index() -> AttackIndex:
    raw = index_from_stix(_tiny_bundle(), release="vT", bundle_sha256="0" * 64,
                          license_text="LICENSE", source="test")
    return AttackIndex.model_validate(raw)


def test_stix_reduction_keeps_ids_names_tactics_parents_and_status() -> None:
    idx = _index()
    k = idx.get("T1558.003")
    assert k is not None
    assert k.full_name == "Steal or Forge Kerberos Tickets: Kerberoasting"
    assert k.parent_id == "T1558" and k.tactic_ids == ["TA0006"] and k.status == "active"
    t1060 = idx.get("T1060")
    assert t1060 is not None and t1060.status == "revoked" and t1060.revoked_by == "T1547.001"
    t1099 = idx.get("T1099")
    assert t1099 is not None and t1099.status == "deprecated"
    assert [s.id for s in idx.siblings("T1558.003")] == ["T1558.004"]
    assert idx.copyright.startswith("Copyright") and idx.release == "vT"


def test_stix_reduction_is_deterministic() -> None:
    a = index_from_stix(_tiny_bundle(), release="vT", bundle_sha256="0" * 64,
                        license_text="L", source="s")
    b = index_from_stix(_tiny_bundle(), release="vT", bundle_sha256="0" * 64,
                        license_text="L", source="s")
    assert a == b


def test_committed_index_is_the_pinned_release_with_attribution() -> None:
    idx = load_attack_index()
    assert idx.release == "v18.1"
    assert "The MITRE Corporation" in idx.copyright
    assert "royalty-free license" in idx.license  # the license must travel with any copy
    k = idx.get("T1558.003")
    assert k is not None and k.tactic_ids == ["TA0006"]
    t1060 = idx.get("T1060")
    assert t1060 is not None and t1060.revoked_by == "T1547.001"


#: Known, reviewed findings against the pinned release. Both are names MITRE changed
#: before v18.1; they are left in the registry so builder_v2 still reproduces the
#: frozen sft_v0.2 exactly (builder_v3 reads names from the index instead). Any NEW
#: finding fails this test.
KNOWN_FINDINGS = {("masquerading", "name"), ("remote_access_software", "name")}


def test_registry_matches_mitre_except_reviewed_findings() -> None:
    findings = verify_registry(load_fact_registry(), load_attack_index())
    errors = {(f.key, f.check) for f in findings if f.severity == "error"}
    assert errors == KNOWN_FINDINGS, sorted(errors ^ KNOWN_FINDINGS)


def test_verifier_catches_a_wrong_tactic() -> None:
    reg = load_fact_registry().model_copy(deep=True)
    reg.attack_techniques["kerberoasting"].tactic_id = "TA0004"
    findings = verify_registry(reg, load_attack_index())
    assert ("kerberoasting", "tactic-id") in {(f.key, f.check) for f in findings}
