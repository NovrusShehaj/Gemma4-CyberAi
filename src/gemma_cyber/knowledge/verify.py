"""Verify the hand-authored fact registry against MITRE's own ATT&CK data.

Every check is mechanical, against `AttackIndex` (built from MITRE's STIX bundle):

* the technique ID is published and **active** (not revoked or deprecated);
* the registry name equals MITRE's full name ("Parent: Sub" for sub-techniques);
* ``parent_id`` matches the ID's parent, and the parent exists;
* ``tactic_id`` is one of MITRE's tactics for the technique, and every tactic *name*
  the registry lists is one of them too;
* each ``forbidden_ids`` entry is not the correct ID, and is either a real other
  technique, a revoked/deprecated ID, or explicitly unknown to MITRE;
* each ``obsolete_ids`` entry is revoked or deprecated, and when the registry says
  what superseded it, that matches MITRE's ``revoked-by`` link.

Key facts / prose are NOT machine-checked here; they stay human-reviewed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from gemma_cyber.knowledge.attack_index import AttackIndex
from gemma_cyber.knowledge.facts import FactRegistry

_TECH_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def normalize_name(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def alias_conflicts(reg: FactRegistry, index: AttackIndex) -> dict[str, list[str]]:
    """Registry aliases that are MITRE's name for a different active technique.

    Returns ``{registry_key: [alias, ...]}``. Such an alias would teach a wrong or
    ambiguous mapping (e.g. "impair defenses" is the parent T1562, not T1562.001).
    """
    names: dict[str, set[str]] = {}
    for t in index.techniques.values():
        if t.status == "active":
            for n in {t.name, t.full_name}:
                names.setdefault(normalize_name(n), set()).add(t.id)
    out: dict[str, list[str]] = {}
    for key in reg.technique_keys():
        r = reg.technique(key)
        bad = [a for a in r.aliases if names.get(normalize_name(a), set()) - {r.id}]
        if bad:
            out[key] = bad
    return out


#: Errors reviewed and kept on purpose, as (key, check). MITRE renamed both techniques;
#: the registry keeps the old names so `builder_v2` still reproduces the frozen sft_v0.2,
#: and sft_v0.3 answers use the current names (docs/training/sft_v0.3.md §3.1). The CLI
#: reports these as reviewed and exits 0; tests/test_attack_index.py requires the
#: registry's errors to be exactly this set, so a new error or a fixed one shows up.
REVIEWED_FINDINGS: frozenset[tuple[str, str]] = frozenset(
    {("masquerading", "name"), ("remote_access_software", "name")})


@dataclass(frozen=True)
class Finding:
    key: str
    check: str
    detail: str
    severity: str = "error"  # error | warning

    def __str__(self) -> str:
        return f"[{self.severity}] {self.key}: {self.check} — {self.detail}"


def verify_registry(registry: FactRegistry, index: AttackIndex) -> list[Finding]:
    findings: list[Finding] = []

    def add(key: str, check: str, detail: str, severity: str = "error") -> None:
        findings.append(Finding(key, check, detail, severity))

    for key in registry.technique_keys():
        t = registry.technique(key)
        m = index.get(t.id)
        if m is None:
            add(key, "id-unknown", f"{t.id} is not in MITRE ATT&CK Enterprise")
            continue
        if m.status != "active":
            add(key, "id-not-active",
                f"{t.id} is {m.status}" + (f" (revoked by {m.revoked_by})" if m.revoked_by else ""))
        if t.name != m.full_name:
            add(key, "name", f"registry {t.name!r} != MITRE {m.full_name!r}")
        if (t.parent_id or None) != m.parent_id:
            add(key, "parent", f"registry parent {t.parent_id!r} != MITRE {m.parent_id!r}")
        if m.parent_id and not index.is_active(m.parent_id):
            add(key, "parent-not-active", f"parent {m.parent_id} is not active")
        if t.tactic_id not in m.tactic_ids:
            add(key, "tactic-id",
                f"{t.tactic_id} not among MITRE tactics {m.tactic_ids} for {t.id}")
        mitre_tactic_names = set(index.tactic_names(t.id))
        for name in (n.strip() for n in t.tactic.split(",")):
            if name and name not in mitre_tactic_names:
                add(key, "tactic-name",
                    f"{name!r} not among MITRE tactics {sorted(mitre_tactic_names)}")
        if index.tactics.get(t.tactic_id) not in {n.strip() for n in t.tactic.split(",")}:
            add(key, "tactic-id-name",
                f"tactic_id {t.tactic_id} is {index.tactics.get(t.tactic_id)!r}, "
                f"not listed in registry tactic {t.tactic!r}")
        for bad in t.forbidden_ids:
            if bad == t.id:
                add(key, "forbidden-is-correct", f"{bad} is the correct ID")
            elif not index.exists(bad):
                add(key, "forbidden-unknown",
                    f"{bad} is not a published ATT&CK ID (fine as a fake-ID trap)", "warning")
        for bad in t.confused_with:
            if bad not in t.forbidden_ids:
                add(key, "confused-not-forbidden",
                    f"{bad} explained in confused_with but missing from forbidden_ids", "warning")

    # "Sibling" claims in key facts are checkable: siblings share a family root (the
    # parent technique, or the technique itself when it has no parent).
    for key in registry.technique_keys():
        t = registry.technique(key)
        own = index.get(t.id)
        family = (own.parent_id or own.id) if own else t.id
        for fact in t.key_facts:
            if "sibling" not in fact.lower():
                continue
            for other in _TECH_ID.findall(fact):
                o = index.get(other)
                if other == t.id or o is None:
                    continue
                if (o.parent_id or o.id) != family:
                    add(key, "key-fact-sibling-claim",
                        f"fact calls {other} a sibling, but it belongs to {o.parent_id or o.id}, "
                        f"not {family}", "warning")

    for key, aliases in alias_conflicts(registry, index).items():
        for a in aliases:
            add(key, "alias-names-other-technique",
                f"alias {a!r} is MITRE's name for a different technique; builders skip it",
                "warning")

    for bad_id, text in registry.obsolete_ids.items():
        m = index.get(bad_id)
        if m is None:
            add(f"obsolete:{bad_id}", "obsolete-unknown", f"{bad_id} is not a published ID")
            continue
        if m.status == "active":
            add(f"obsolete:{bad_id}", "obsolete-is-active", f"{bad_id} is still active in MITRE")
        claimed = [i for i in _TECH_ID.findall(text) if i != bad_id]
        if m.revoked_by and claimed and m.revoked_by not in claimed:
            add(f"obsolete:{bad_id}", "obsolete-successor",
                f"text names {claimed}, MITRE says revoked by {m.revoked_by}")
    return findings
