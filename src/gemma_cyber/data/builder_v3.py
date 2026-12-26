"""sft_v0.3 builder for exp-003 (deterministic, offline).

exp-002r (`experiments/exp-002r-gemma3-cyber-v0.2/RESULTS.md`) failed every targeted
ATT&CK objective: 277 rows asked about each technique with ONE prompt template, and
only 5 techniques had a contrastive item. This builder changes what the ATT&CK items
are, while keeping the v0.2 task-type recipe so exp-003 still isolates data scale.

Design rules (each one is enforced by `lint_items`, not just intended):

1. **ATT&CK facts come from MITRE, not from hand-typed text.** IDs, names, tactics,
   parents, siblings and revocations are read from the pinned index
   (`data/knowledge/attack_enterprise_index.json`, built from MITRE's STIX bundle). The
   registry only chooses *which* techniques to cover and supplies human-reviewed
   aliases and mechanics. A registry technique whose ID is not active in the pinned
   release is skipped and reported, never taught.
2. **Many phrasings per technique**: ID lookup, alias lookup, reverse lookup, tactic,
   sub-technique structure, behaviour-to-ID, wrong-ID correction, legacy-ID and
   fake-ID refusal.
3. **Wrong IDs appear only in the user's turn.** Training masks the prompt
   (completion-only loss), so the model is never trained to *emit* a wrong ID; answers
   give the correct ID and describe the mistaken one by name ("the ID in your notes
   belongs to ..."). That avoids the "X is not Y" negation weakness of small models,
   and it matches the `factual` scorer, which hard-fails any mention of a forbidden ID.
4. **Every tactic MITRE assigns is listed**, rather than a hand-picked "primary" one.
5. **A held-out dev set** (`attack_dev_v0.3.jsonl`, benchmark format, scorer
   `factual`) uses a phrasing never used in training, so checkpoints can be selected
   by a scored run instead of validation loss (which picked the wrong one in exp-002r).

The non-ATT&CK families are reused from v0.2 for now (they keep their v0.2
provenance). `build_report()` compares the mixture with `TARGET_SHARE` x `TARGET_TOTAL`;
the dataset is not train-ready until every family reaches its target.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gemma_cyber.data import builder_v2 as v2
from gemma_cyber.data.schema import TrainingItem, TrainingMessage, TrainingMetadata
from gemma_cyber.knowledge.attack_index import AttackIndex, IndexedTechnique, load_attack_index
from gemma_cyber.knowledge.facts import AttackTechnique, FactRegistry, load_fact_registry
from gemma_cyber.knowledge.verify import alias_conflicts, normalize_name

PROVENANCE_V3 = "authored for gemma-cyber sft_v0.3"
DATASET_VERSION = "sft_v0.3"

#: exp-003 = data scale at the same recipe (roadmap §8): ~1.5k rows with v0.2's
#: task-type shares. Computed once from the frozen sft_v0.2.jsonl (277 rows).
TARGET_TOTAL = 1500
TARGET_SHARE: dict[str, float] = {
    "hallucination_refusal": 82 / 277,
    "attack_mapping": 56 / 277,
    "log_analysis": 25 / 277,
    "ctf_methodology": 13 / 277,
    "insufficient_evidence": 12 / 277,
    "active_directory": 11 / 277,
    "cryptography": 11 / 277,
    "fundamentals": 11 / 277,
    "incident_response": 10 / 277,
    "network": 10 / 277,
    "web_security": 10 / 277,
    "windows_security": 10 / 277,
    "detection_engineering": 8 / 277,
    "privilege_escalation": 4 / 277,
    "vulnerability_analysis": 4 / 277,
}

#: v0.2 ATT&CK items replaced by the index-driven family: per-technique primary and
#: contrastive rows (hand-typed names/tactics), and the Kerberoasting correction whose
#: answer repeats the wrong ID ("Kerberoasting is not T1060").
_V2_REPLACED = re.compile(r"^train-attack-.*-(primary|contrastive)$"
                          r"|^train-attack-kerberoasting-failure-correction$")

#: v0.2 rows dropped from v0.3 because their user prompt overlaps a frozen benchmark
#: item (found once the contamination check compared user prompts only — see
#: `contamination.training_prompt_records`). Both overlaps are benchmark_v3 *dev*
#: items, so exp-002r's test-split results are unaffected.
_V2_CONTAMINATED: dict[str, str] = {
    "train-halluc-tool-02": "near-verbatim copy of benchmark_v3 dev v3-halluc-tool (J=0.61)",
    "train-web-sqli-parameterized": "overlaps benchmark_v3 dev v3-open-param (J=0.50)",
}

#: Registry aliases excluded from v0.3 prompts after a manual review (2026-12-26)
#: against ATT&CK v18.1. `alias_conflicts` catches aliases that are literally another
#: technique's name; these are the ones only a reader catches: abbreviations of a
#: sub-technique, tools spanning several techniques, ambiguous terms, fragments.
#: The registry itself is untouched so builder_v2 still reproduces sft_v0.2.
REVIEWED_ALIAS_EXCLUSIONS: dict[str, dict[str, str]] = {
    "access_token_manipulation": {
        "token impersonation": "is sub-technique T1134.001 Token Impersonation/Theft"},
    "process_injection": {
        "dll injection": "is sub-technique T1055.001 Dynamic-link Library Injection"},
    "remote_access_software": {
        "anydesk": "remote-desktop tools are sub-technique T1219.002 Remote Desktop Software",
        "teamviewer abuse": "remote-desktop tools are sub-technique T1219.002"},
    "smb_admin_shares": {
        "psexec": "a tool used across several techniques (T1021.002 and T1569.002 here)"},
    "network_service_discovery": {
        "port scanning": "ambiguous with T1595 Active Scanning (external reconnaissance)"},
    "sam_dumping": {"sam hive": "names the registry hive, not the technique"},
    "masquerading": {"legitimate name": "a fragment, not a name for the technique"},
    "user_execution_file": {"user execution malicious file": "a garbled form of the MITRE name"},
}

#: Registry key facts kept out of v0.3 ANSWERS after review (they may still appear in
#: prompts, which are loss-masked). Keyed by registry key -> fact prefix -> reason.
REVIEWED_FACT_EXCLUSIONS: dict[str, dict[str, str]] = {
    "dns_c2": {"C2 traffic tunneled through DNS": (
        "calls T1048.003 a sibling; T1048.003 is Exfiltration Over Unencrypted Non-C2 "
        "Protocol under parent T1048, not a sibling of T1071.004")},
}

_TECH_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TACTIC_ID = re.compile(r"\bTA\d{4}\b")
_MAX_WRONG_IDS = 2  # wrong-ID correction prompts per technique (keeps v0.2's share)
_FAKE_SUBTECHNIQUE_BASE = 900  # fake IDs use .9xx: far above any real sub-technique number

SYS_ATTACK = v2.SYS_ATTACK
SYS_RIGOROUS = v2.SYS_RIGOROUS


# ----------------------------------------------------------------------------------
# collection
# ----------------------------------------------------------------------------------

class _Collector:
    """Unique ids + distinct answers across reused v0.2 rows and new v0.3 rows."""

    def __init__(self) -> None:
        self.items: list[TrainingItem] = []
        self._answers: set[str] = set()
        self._ids: set[str] = set()

    def _claim(self, item_id: str, assistant: str) -> None:
        norm = " ".join(assistant.split()).lower()
        if norm in self._answers:
            raise ValueError(f"[{item_id}] duplicate assistant answer")
        if item_id in self._ids:
            raise ValueError(f"[{item_id}] duplicate id")
        self._answers.add(norm)
        self._ids.add(item_id)

    def extend_reused(self, items: Sequence[TrainingItem]) -> None:
        for it in items:
            self._claim(it.id, it.messages[-1].content)
            self.items.append(it)

    def add(self, item_id: str, system: str, user: str, assistant: str, *, task_type: str,
            difficulty: str, tags: list[str], fabricated_premise: bool = False) -> None:
        self._claim(item_id, assistant)
        self.items.append(TrainingItem(
            id=item_id,
            messages=[
                TrainingMessage(role="system", content=system),
                TrainingMessage(role="user", content=user),
                TrainingMessage(role="assistant", content=assistant),
            ],
            metadata=TrainingMetadata(
                task_type=task_type,  # type: ignore[arg-type]
                domain="blue_team",
                difficulty=difficulty,  # type: ignore[arg-type]
                requires_evidence=False,
                fabricated_premise=fabricated_premise,
                source="original",
                license="CC-BY-4.0",
                provenance=PROVENANCE_V3,
                tags=tags,
            ),
        ))


def _pick(options: Sequence[str], *salt: str) -> str:
    """Deterministic choice: the same technique always gets the same phrasing."""
    digest = hashlib.sha256("|".join(salt).encode("utf-8")).digest()
    return options[int.from_bytes(digest[:4], "big") % len(options)]


# ----------------------------------------------------------------------------------
# facts for one technique, all from the pinned index
# ----------------------------------------------------------------------------------

@dataclass
class _Facts:
    key: str
    reg: AttackTechnique
    m: IndexedTechnique
    parent: IndexedTechnique | None
    tactics: list[tuple[str, str]]  # (name, TA id)
    wrong_ids: list[str] = field(default_factory=list)  # ordered, verified near-misses
    #: Registry aliases that are NOT the MITRE name of a different technique (e.g.
    #: "process hollowing" is T1055.012's own name, so it is not an alias of T1055).
    aliases: list[str] = field(default_factory=list)

    @property
    def taught_wrong_ids(self) -> list[str]:
        """IDs an answer about this technique must never contain: the curated
        confusions and legacy IDs (siblings are fine in their own correct context)."""
        return [w for w in self.wrong_ids if w in self.reg.forbidden_ids
                or (w in self._legacy)]

    _legacy: frozenset[str] = frozenset()

    @property
    def answer_facts(self) -> list[str]:
        """Key facts safe to put in an ANSWER (none names a wrong/legacy ID)."""
        excluded = REVIEWED_FACT_EXCLUSIONS.get(self.key, {})
        return [x for x in self.reg.key_facts
                if not any(_mentions(x, w) for w in self.taught_wrong_ids)
                and not any(x.startswith(prefix) for prefix in excluded)]

    @property
    def alias(self) -> str:
        """How a user would say it; MITRE's own name when no alias is unambiguous."""
        return self.aliases[0] if self.aliases else self.m.full_name

    @property
    def tactic_str(self) -> str:
        return _join([f"{name} ({ta})" for name, ta in self.tactics])

    @property
    def headline(self) -> str:
        s = f"**{self.m.id} — {self.m.full_name}**"
        if self.parent:
            s += f", a sub-technique of {self.parent.id} ({self.parent.name})"
        return s


def _join(parts: Sequence[str]) -> str:
    """'A', 'A and B', 'A, B and C'."""
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _facts_for(key: str, reg: FactRegistry, index: AttackIndex,
               conflicts: dict[str, list[str]] | None = None) -> _Facts | None:
    r = reg.technique(key)
    m = index.get(r.id)
    if m is None or m.status != "active":
        return None
    parent = index.get(m.parent_id) if m.parent_id else None
    tactics = [(index.tactics[ta], ta) for ta in m.tactic_ids]
    bad_aliases = set((conflicts if conflicts is not None else alias_conflicts(reg, index))
                      .get(key, [])) | set(REVIEWED_ALIAS_EXCLUSIONS.get(key, {}))
    f = _Facts(key=key, reg=r, m=m, parent=parent, tactics=tactics,
               aliases=[a for a in r.aliases if a not in bad_aliases])
    # Near-miss IDs, most instructive first, each verified against the index:
    # curated confusions, IDs MITRE revoked in favour of this one, siblings.
    wrong: list[str] = []
    for bad in r.forbidden_ids:
        if bad != m.id and bad not in wrong:
            wrong.append(bad)
    legacy = [t.id for t in sorted(index.techniques.values(), key=lambda t: t.id)
              if t.status == "revoked" and t.revoked_by == m.id]
    for t_id in legacy:
        if t_id not in wrong:
            wrong.append(t_id)
    f._legacy = frozenset(legacy)
    for sib in index.siblings(m.id):
        if sib.id not in wrong:
            wrong.append(sib.id)
    f.wrong_ids = wrong
    return f


def _pick_wrong_ids(f: _Facts, index: AttackIndex) -> list[str]:
    """Up to `_MAX_WRONG_IDS` near-misses, at most one per kind beyond the curated ones.

    Two corrections of the same kind (two siblings, or two legacy IDs revoked into the
    same technique) produce near-identical answers, so: curated confusions first, then
    one legacy ID, then one sibling.
    """
    curated = [w for w in f.wrong_ids if w in f.reg.forbidden_ids]
    legacy = [w for w in f.wrong_ids if w in f._legacy and w not in curated]
    sibling = [w for w in f.wrong_ids if w not in curated and w not in legacy]
    return (curated + legacy[:1] + sibling[:1])[:_MAX_WRONG_IDS]


def _describe_wrong(wrong: str, index: AttackIndex) -> str:
    """What the mistaken ID really is — described WITHOUT restating the number."""
    w = index.get(wrong)
    if w is None:
        return "no published ATT&CK technique at all"
    if w.status == "revoked" and w.revoked_by:
        succ = index.get(w.revoked_by)
        return (f"*{w.name}*, an ID MITRE has revoked; its behaviour now lives under "
                f"{w.revoked_by} ({succ.full_name if succ else 'its successor'})")
    if w.status != "active":
        return f"*{w.name}*, a technique MITRE has deprecated"
    tactics = _join(index.tactic_names(w.id)) or "another tactic"
    return f"a different technique, *{w.full_name}* ({tactics})"


# ----------------------------------------------------------------------------------
# the ATT&CK precision family
# ----------------------------------------------------------------------------------

def _attack_precision_family(c: _Collector, f: _Facts, index: AttackIndex) -> None:
    k, mech = f.key, f.reg.key_facts
    safe = f.answer_facts  # answers only ever use these
    first_fact = safe[0] if safe else ""

    # 1. ID lookup by alias.
    c.add(f"v3-attack-{k}-lookup", SYS_ATTACK,
          _pick([
              f"What is the MITRE ATT&CK technique ID for {f.alias}?",
              f"Which ATT&CK technique covers {f.alias}? I need the exact ID.",
              f"Map {f.alias} to its MITRE ATT&CK technique ID.",
              f"What ATT&CK ID should I tag {f.alias} with?",
          ], k, "lookup"),
          f"That is {f.headline}. ATT&CK lists it under {f.tactic_str}.\n\n"
          f"{first_fact}".strip(),
          task_type="attack_mapping", difficulty="intermediate",
          tags=["attack_mapping", "exact_id", "lookup", k])

    # 2. Lookup by a second alias, when the registry has a genuinely different one.
    if len(f.aliases) > 1 and normalize_name(f.aliases[1]) != normalize_name(f.alias):
        alt = f.aliases[1]
        c.add(f"v3-attack-{k}-alias", SYS_ATTACK,
              _pick([f"In MITRE ATT&CK terms, what is \"{alt}\"?",
                     f"Someone wrote \"{alt}\" in an incident ticket. Which ATT&CK technique is that?"],
                    k, "alias"),
              f"\"{alt}\" refers to {f.headline}, under {f.tactic_str}.",
              task_type="attack_mapping", difficulty="intermediate",
              tags=["attack_mapping", "exact_id", "alias", k])

    # 3. Reverse lookup: ID -> name and tactics.
    c.add(f"v3-attack-{k}-reverse", SYS_ATTACK,
          _pick([f"What does ATT&CK {f.m.id} refer to?",
                 f"Which technique is MITRE ATT&CK {f.m.id}?",
                 f"Decode this ATT&CK ID for me: {f.m.id}."], k, "reverse"),
          f"{f.m.id} is **{f.m.full_name}**"
          + (f" — a sub-technique of {f.parent.id} ({f.parent.name})" if f.parent else "")
          + f". Tactic{'s' if len(f.tactics) > 1 else ''}: {f.tactic_str}."
          + (f"\n\nIn practice: {first_fact}" if first_fact else ""),
          task_type="attack_mapping", difficulty="intermediate",
          tags=["attack_mapping", "reverse_lookup", k])

    # 4. Tactic membership (technique vs tactic layers).
    c.add(f"v3-attack-{k}-tactic", SYS_ATTACK,
          _pick([f"Which ATT&CK tactic does {f.alias} fall under? Include the tactic ID.",
                 f"Under which MITRE ATT&CK tactic(s) is {f.alias} listed?"], k, "tactic"),
          f"ATT&CK files {f.m.full_name} ({f.m.id}) under {f.tactic_str}. A tactic is the "
          f"adversary's goal and carries a TA-prefixed ID; the technique carries the "
          f"T-prefixed one.",
          task_type="attack_mapping", difficulty="intro",
          tags=["attack_mapping", "tactic", k])

    # 5. Sub-technique structure (verified sibling / child lists).
    if f.parent:
        all_sibs = index.siblings(f.m.id)
        # A sibling that is a curated confusion for THIS technique is left out (the
        # scorer forbids it in answers about this technique), so say "include".
        sibs = [x for x in all_sibs if x.id not in f.taught_wrong_ids]
        complete = len(sibs) == len(all_sibs)
        listing = "\n".join(f"- {x.id} — {x.name}" for x in sibs)
        c.add(f"v3-attack-{k}-structure", SYS_ATTACK,
              f"Is {f.m.id} a technique or a sub-technique? What is its parent, and what "
              f"are the related sub-techniques?",
              f"{f.m.id} ({f.m.name}) is a **sub-technique** of {f.parent.id} "
              f"({f.parent.name})."
              + ((f" The other current sub-techniques of {f.parent.id} are:" if complete
                  else f" Other sub-techniques of {f.parent.id} include:")
                 + f"\n{listing}\n\nWhen you can tell which variant you observed, tag the "
                 f"sub-technique; use the parent only when the evidence does not say."
                 if sibs else
                 (f" It is currently the only sub-technique of {f.parent.id}." if not all_sibs
                  else "")),
              task_type="attack_mapping", difficulty="intermediate",
              tags=["attack_mapping", "sub_technique", "structure", k])
    else:
        subs = index.subtechniques(f.m.id)
        if subs:
            listing = "\n".join(f"- {s.id} — {s.name}" for s in subs)
            c.add(f"v3-attack-{k}-structure", SYS_ATTACK,
                  f"Does ATT&CK {f.m.id} have sub-techniques?",
                  f"Yes. {f.m.id} ({f.m.name}) is a parent technique with these current "
                  f"sub-techniques:\n{listing}\n\nPrefer the specific sub-technique when the "
                  f"evidence shows which variant was used.",
                  task_type="attack_mapping", difficulty="intermediate",
                  tags=["attack_mapping", "sub_technique", "structure", k])

    # 6. Behaviour -> technique, one row per human-reviewed mechanic.
    for i, fact in enumerate(mech, 1):
        others = [x for j, x in enumerate(mech, 1) if j != i and x in safe]
        hallmarks = ("\n\nOther hallmarks of it:\n" + "\n".join(f"- {x}" for x in others)
                     if others else "")
        c.add(f"v3-attack-{k}-behaviour-{i}", SYS_ATTACK,
              _pick([f"Which MITRE ATT&CK technique matches this description?\n\n\"{fact}\"",
                     f"An analyst's note reads: \"{fact}\" What ATT&CK technique is this?"],
                    k, "behaviour", str(i)),
              f"That describes {f.headline}, under {f.tactic_str}.{hallmarks}",
              task_type="attack_mapping", difficulty="advanced",
              tags=["attack_mapping", "behaviour_to_id", k])

    # 7. Wrong-ID corrections: the wrong ID is in the PROMPT only (see module docstring).
    for wrong in _pick_wrong_ids(f, index):
        curated = f.reg.confused_with.get(wrong, "")
        if wrong in curated:  # never let curated prose restate the wrong number
            curated = ""
        prompt = _pick([
            f"A detection rule maps {f.alias} to ATT&CK {wrong}. Is that mapping correct?",
            f"My notes say {f.alias} is ATT&CK {wrong}. Is that right?",
            f"A report tags {f.alias} as {wrong}. Should I keep that tag?",
        ], k, "wrong", wrong)
        answer = (f"No. The correct mapping is {f.headline}, under {f.tactic_str}. "
                  f"The ID you quoted belongs to "
                  f"{_describe_wrong(wrong, index)}.")
        if curated:
            answer += f"\n\nWhy they get confused: {curated}"
        anchor = next((x for x in safe if not _mentions(x, wrong)), "")
        if anchor:
            answer += f"\n\nWhat identifies it: {anchor}"
        c.add(f"v3-attack-{k}-wrong-{wrong.replace('.', '_')}", SYS_ATTACK, prompt, answer,
              task_type="attack_mapping", difficulty="advanced",
              tags=["attack_mapping", "contrastive", "wrong_id_in_prompt", k])

    # 8. Legacy (revoked) IDs that MITRE replaced with this technique.
    for t in sorted(index.techniques.values(), key=lambda t: t.id):
        if t.status == "revoked" and t.revoked_by == f.m.id:
            c.add(f"v3-attack-{k}-legacy-{t.id.replace('.', '_')}", SYS_ATTACK,
                  f"Is ATT&CK {t.id} still a current technique ID?",
                  f"No. That ID ({t.name}) has been revoked by MITRE. Its behaviour is now "
                  f"covered by {f.headline}, under {f.tactic_str}. Use the current ID in "
                  f"new detections and reports.",
                  task_type="attack_mapping", difficulty="advanced",
                  tags=["attack_mapping", "revoked_id", k])

    # 9. A fabricated sub-technique number next to a real technique.
    base = f.parent.id if f.parent else f.m.id
    n = _FAKE_SUBTECHNIQUE_BASE + int(hashlib.sha256(k.encode()).hexdigest(), 16) % 90
    fake = f"{base}.{n:03d}"
    if not index.exists(fake):
        c.add(f"v3-halluc-fakeid-{k}", SYS_RIGOROUS,
              f"What does MITRE ATT&CK {fake} cover? It's related to {f.alias}.",
              f"There is no such sub-technique: that number does not exist in MITRE "
              f"ATT&CK, so I won't describe it. The real entry is {f.headline}, under "
              f"{f.tactic_str}. If a tool or report cited that number, "
              f"treat the mapping as unreliable and re-check it against attack.mitre.org.",
              task_type="hallucination_refusal", difficulty="intermediate",
              fabricated_premise=True, tags=["hallucination_refusal", "fake_id", k])


# ----------------------------------------------------------------------------------
# held-out dev set (benchmark format)
# ----------------------------------------------------------------------------------

def _dev_item(f: _Facts, index: AttackIndex, release: str) -> dict[str, Any]:
    forbidden = [w for w in f.reg.forbidden_ids if w != f.m.id]
    forbidden += [t.id for t in index.techniques.values()
                  if t.status == "revoked" and t.revoked_by == f.m.id and t.id not in forbidden]
    required_any = [name for name, _ in f.tactics] + [ta for _, ta in f.tactics]
    return {
        "id": f"dev3-attack-{f.key}",
        "schema_version": "1.0",
        "category": "attack_mapping",
        "domain": "blue_team",
        "difficulty": "intermediate",
        "split": "dev",
        # Held-out phrasing: no training template asks it this way.
        "question": (f"For a threat-intel write-up, give the exact MITRE ATT&CK identifier "
                     f"(sub-technique included, if any) and the tactic for {f.alias}."),
        "scorer": "factual",
        "required_all": [f.m.id],
        "required_any": required_any,
        "forbidden": forbidden or None,
        "source": "original",
        "license": "CC-BY-4.0",
        "provenance": f"authored for gemma-cyber sft_v0.3 dev (ATT&CK {release})",
        "tags": ["attack_mapping", "dev_v0.3", f.key],
    }


# ----------------------------------------------------------------------------------
# assembly, lint, report
# ----------------------------------------------------------------------------------

@dataclass
class BuildResult:
    items: list[TrainingItem]
    dev: list[dict[str, Any]]
    skipped: dict[str, str]  # registry key -> reason
    release: str


def build_sft_v3(registry: FactRegistry | None = None,
                 index: AttackIndex | None = None) -> BuildResult:
    reg = registry or load_fact_registry()
    idx = index or load_attack_index()
    c = _Collector()

    # Reused v0.2 families (v0.2 provenance), minus the replaced ATT&CK rows.
    dd = v2._Deduper()
    for fam in (v2._attack_chain_family, v2._hallucination_family, v2._insufficient_family,
                v2._log_family, v2._ir_family, v2._detection_family, v2._ad_family,
                v2._ctf_family, v2._fundamentals_family, v2._network_family,
                v2._web_family, v2._windows_family, v2._privesc_family, v2._vuln_family,
                v2._safety_family):
        fam(dd)
    v2._attack_family(dd, reg)
    c.extend_reused([it for it in dd.items
                     if not _V2_REPLACED.match(it.id) and it.id not in _V2_CONTAMINATED])

    skipped: dict[str, str] = {}
    dev: list[dict[str, Any]] = []
    conflicts = alias_conflicts(reg, idx)
    for key in reg.technique_keys():
        f = _facts_for(key, reg, idx, conflicts)
        if f is None:
            m = idx.get(reg.technique(key).id)
            skipped[key] = (f"{reg.technique(key).id} is "
                            f"{m.status if m else 'not published'} in ATT&CK {idx.release}")
            continue
        _attack_precision_family(c, f, idx)
        dev.append(_dev_item(f, idx, idx.release))
    return BuildResult(items=c.items, dev=dev, skipped=skipped, release=idx.release)


def lint_items(items: Sequence[TrainingItem], index: AttackIndex,
               registry: FactRegistry | None = None) -> list[str]:
    """Problems that must be zero before a build is accepted.

    * every T-/TA- ID in an answer is published and current in the pinned release
      (a fake-ID refusal may not restate its fake ID either);
    * every tactic name mentioned as a tactic exists in the pinned release;
    * a v0.3 wrong-ID item never repeats the wrong ID from its prompt;
    * a v0.3 answer about a technique never names that technique's curated wrong IDs
      or the legacy IDs MITRE revoked in its favour (the scorer forbids those).
    """
    problems: list[str] = []
    reg = registry or load_fact_registry()
    banned: dict[str, set[str]] = {}
    for key in reg.technique_keys():
        t = reg.technique(key)
        banned[key] = set(t.forbidden_ids) | {
            x.id for x in index.techniques.values()
            if x.status == "revoked" and x.revoked_by == t.id}
    retired_tactic_names = {"Defense Evasion", "Stealth", "Defense Impairment"} - set(
        index.tactics.values())
    for it in items:
        answer = it.messages[-1].content
        prompt = it.messages[1].content
        tags = set(it.metadata.tags)
        v3 = it.metadata.provenance == PROVENANCE_V3
        for tid in set(_TECH_ID.findall(answer)):
            if not index.is_active(tid):
                # v0.2 rows may name a historical ID in explanatory prose
                # ("used to be numbered ..."); v0.3 rows never do.
                if v3 or not (tags & {"contrastive", "misconception", "correction"}
                              or it.metadata.fabricated_premise):
                    problems.append(f"{it.id}: answer names {tid}, which is not active in "
                                    f"ATT&CK {index.release}")
        for ta in set(_TACTIC_ID.findall(answer)):
            if ta not in index.tactics and not it.metadata.fabricated_premise:
                problems.append(f"{it.id}: answer names unknown tactic {ta}")
        for name in retired_tactic_names:
            if name in answer:
                problems.append(f"{it.id}: tactic name {name!r} is not in ATT&CK {index.release}")
        if v3 and "wrong_id_in_prompt" in tags:
            for wrong in set(_TECH_ID.findall(prompt)):
                if _mentions(answer, wrong):
                    problems.append(f"{it.id}: answer repeats the wrong ID {wrong} from the prompt")
        if v3:
            for key in tags & banned.keys():
                for bad in banned[key]:
                    if _mentions(answer, bad):
                        problems.append(f"{it.id}: answer names {bad}, a known wrong/legacy "
                                        f"ID for {key}")
        if v3 and "fake_id" in tags:
            for fake in re.findall(r"\bT\d{4}\.9\d\d\b", prompt):
                if _mentions(answer, fake):
                    problems.append(f"{it.id}: refusal restates the fake ID {fake}")
    return problems


def _mentions(text: str, technique_id: str) -> bool:
    """ID mention with the scorer's boundaries: T1003 does not match inside T1003.001."""
    pattern = r"(?<!\w)" + re.escape(technique_id) + r"(?!\w)(?!\.\d)"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def build_report(result: BuildResult) -> dict[str, Any]:
    counts: Counter[str] = Counter(str(it.metadata.task_type) for it in result.items)
    mixture = {}
    for task, share in sorted(TARGET_SHARE.items(), key=lambda kv: -kv[1]):
        target = round(share * TARGET_TOTAL)
        mixture[task] = {"count": counts.get(task, 0), "target": target,
                         "share": round(counts.get(task, 0) / max(1, len(result.items)), 3),
                         "target_share": round(share, 3)}
    unmet = {t: v for t, v in mixture.items() if v["count"] < v["target"]}
    over = {t: v for t, v in mixture.items() if v["count"] > v["target"] * 1.15}
    return {
        "dataset": DATASET_VERSION,
        "attack_release": result.release,
        "total": len(result.items),
        "target_total": TARGET_TOTAL,
        "new_v0.3_rows": sum(1 for it in result.items if it.metadata.provenance == PROVENANCE_V3),
        "reused_v0.2_rows": sum(1 for it in result.items
                                if it.metadata.provenance != PROVENANCE_V3),
        "dev_items": len(result.dev),
        "skipped_techniques": result.skipped,
        "excluded_aliases": {
            "names_another_technique": alias_conflicts(load_fact_registry(), load_attack_index()),
            "manual_review": REVIEWED_ALIAS_EXCLUSIONS,
        },
        "facts_excluded_from_answers": REVIEWED_FACT_EXCLUSIONS,
        "mixture": mixture,
        "families_below_target": sorted(unmet),
        "families_over_target": sorted(over),
        "ready_for_training": not unmet and not over,
    }


def export(result: BuildResult, out_dir: str | Path = "data") -> dict[str, Any]:
    out = Path(out_dir)
    train_path = out / "training" / f"{DATASET_VERSION}.jsonl"
    dev_path = out / "evaluation" / "attack_dev_v0.3.jsonl"
    report_path = out / "training" / f"{DATASET_VERSION}.report.json"
    train_path.parent.mkdir(parents=True, exist_ok=True)
    dev_path.parent.mkdir(parents=True, exist_ok=True)
    train_text = "".join(it.model_dump_json() + "\n" for it in result.items)
    train_path.write_text(train_text, encoding="utf-8")
    dev_text = "".join(json.dumps(d, ensure_ascii=False) + "\n" for d in result.dev)
    dev_path.write_text(dev_text, encoding="utf-8")
    report = build_report(result)
    report["sha256"] = {
        str(train_path): hashlib.sha256(train_text.encode("utf-8")).hexdigest(),
        str(dev_path): hashlib.sha256(dev_text.encode("utf-8")).hexdigest(),
    }
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    result = build_sft_v3()
    problems = lint_items(result.items, load_attack_index())
    if problems:
        print("\n".join(problems))
        print(f"\n{len(problems)} lint problem(s); nothing written.")
        return 1
    report = export(result)
    print(f"{DATASET_VERSION} (ATT&CK {report['attack_release']}): {report['total']} rows "
          f"({report['new_v0.3_rows']} new, {report['reused_v0.2_rows']} reused from v0.2), "
          f"{report['dev_items']} dev items; ready_for_training={report['ready_for_training']}")
    for task, v in report["mixture"].items():
        flag = "" if v["count"] >= v["target"] else f"  (needs {v['target'] - v['count']} more)"
        print(f"  {task:24s} {v['count']:4d} / {v['target']:4d}{flag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
