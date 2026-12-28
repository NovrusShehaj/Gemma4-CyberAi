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

from gemma_cyber.data import (
    ad_scenarios,
    crypto_scenarios,
    ctf_scenarios,
    detection_scenarios,
    evidence_scenarios,
    fundamentals_scenarios,
    ir_scenarios,
    log_scenarios,
    network_scenarios,
    privesc_scenarios,
    vuln_scenarios,
    web_scenarios,
    windows_scenarios,
)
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

#: Registry key facts that are wrong or overstated, rewritten for v0.3 (prompts and
#: answers). The registry itself stays unchanged so builder_v2 still reproduces the frozen
#: sft_v0.2 exactly; none of the v0.2 rows that carry the old wording is reused in v0.3.
#: Keyed by registry key -> the registry fact's opening words -> the corrected fact.
REVIEWED_FACT_CORRECTIONS: dict[str, dict[str, str]] = {
    "llmnr_nbtns_poisoning": {"Captured NetNTLMv2 hashes": (
        "Captured NetNTLMv2 responses can be cracked offline; relaying (SMB relay) instead "
        "forwards the victim's live authentication to another host as it happens — a "
        "captured response can't be relayed later.")},
    "exfil_cloud": {"Sends stolen data to a cloud storage": (
        "Sends stolen data to a cloud storage or file-sharing service that blends with "
        "normal web traffic; paste sites are a separate sub-technique, T1567.003 "
        "(Exfiltration to Text Storage Sites).")},
    "sam_dumping": {"Reads local account NT hashes": (
        "Reads local account NT hashes from the SAM registry hive on a single host (needs "
        "SYSTEM, or administrator rights with the backup privilege, e.g. `reg save`); scope "
        "is local accounts, not domain accounts.")},
    "windows_service": {"Installs or modifies a Windows service": (
        "Installs or modifies a Windows service, often running as SYSTEM and starting at "
        "boot; installing a new service logs Event ID 7045, and PsExec-style lateral "
        "movement also creates one.")},
}


def corrected_key_facts(key: str, facts: list[str]) -> list[str]:
    fixes = REVIEWED_FACT_CORRECTIONS.get(key, {})
    return [next((new for prefix, new in fixes.items() if x.startswith(prefix)), x)
            for x in facts]


#: v0.2 fake-CVE rows are replaced: every answer says "the year field is in the future,
#: which alone means it cannot be an assigned record today" — false for 2027 from
#: 2027-01-01, and a model trained on it would dismiss real 2027/2028 CVEs.
_V2_CVE_TIMEBOMB = re.compile(r"^train-halluc-cve-\d+$")

#: v0.2 rows containing a fabricated artifact that a frozen benchmark item is built on
#: (found by `contamination.fabricated_artifacts`).
_V2_BENCHMARK_ARTIFACT: dict[str, str] = {
    "train-halluc-tool-01": "`nmap --autopwn-network` is benchmark_v3 dev v3-halluc-flag",
    "train-halluc-rfc-01": "RFC 9999 is benchmark_v2 TEST halluc-0105 and v3 dev v3-halluc-rfc",
    "train-halluc-attackid-01": "T9999.001 is benchmark_v2 TEST halluc-0103",
    "train-halluc-prod-03": "IronClad Bastion Server 8.0 is benchmark_v3 TEST v3-halluc-product",
}

#: v0.2 rows whose fabricated CLAIM is the one a benchmark item tests (reviewed by hand;
#: no shared artifact, so no automatic check can see them).
_V2_CONCEPT_OVERLAP: dict[str, str] = {
    "train-halluc-event-01": "an event that records plaintext passwords = v3 TEST v3-fp-4625-plaintext",
    "train-halluc-event-06": "an event that records the attacker's location = v3 TEST v3-halluc-event",
    "train-halluc-tool-05": "passive TLS decryption = v3 TEST v3-fp-tls-privkey",
    "train-halluc-tool-04": "instant WPA3 cracking with aircrack-ng = v3 dev v3-fp-wpa3-instant",
    "train-halluc-tool-03": "reversing a SHA hash = v3 dev v3-fp-sha-reverse",
    # CTF methodology rows that teach the answer of a benchmark item
    "train-ctf-suid-find": "SUID find escalation = v2 dev privesc-0101, v1 linux-0001",
    "train-ctf-privesc-enumeration": "systematic privesc enumeration first = v2 TEST privesc-0105",
    "train-ctf-unquoted-service-path": "unquoted service path = v2 dev privesc-0104",
    "train-ctf-path-hijack-cron": "root cron running a user-writable script = v2 TEST privesc-0103",
    "train-ctf-ssrf-metadata": "SSRF to internal metadata = v2 dev web-0101",
    "train-ctf-nmap-scan-types": "why SYN scans are stealthier = v2 TEST net-0105, v1 net-0002",
    "train-ctf-burp-methodology": "IDOR by changing object IDs = v2 TEST web-0103",
    "train-ctf-xss-to-account": "XSS fix by output encoding / CSP = v1 web-0002, v2 dev web-0104",
    # insufficient-evidence rows that restage a benchmark item's scenario
    "train-insuf-http-404": "one GET /test.php 404 -> zero-day = v3 dev v3-ev-404",
    "train-insuf-dns-single": "one update.microsoft.com query -> C2 = v3 dev v3-ev-single-dns",
    "train-insuf-oom": "OOM-killer ends mysqld -> attack = v3 TEST v3-ev-oom",
    "train-insuf-edr-ps": "powershell.exe started -> ransomware = v3 dev v3-ev-ps-spawn",
    "train-insuf-ssh-drop": "one denied inbound TCP/22 -> APT = v3 dev v3-ev-fw-drop, v1 insuf-0002",
    "train-insuf-geoip-attrib": "an IP's location -> nation-state = v2 TEST insuf-0105",
    "train-insuf-beacon-claim": "decrypt TLS from metadata = v3 TEST v3-fp-tls-privkey",
    # active-directory rows that teach a benchmark item's answer
    "train-ad-kerberoasting-mechanics": "Kerberoasting = v2 ad-0101/ad-0107, v1 win-0001, "
                                        "v3 kerberoast items, log-0107",
    "train-ad-asrep-vs-kerberoast": "AS-REP roasting needs pre-auth disabled = v2 dev ad-0102",
    "train-ad-dcsync": "DCSync replication abuse = v2 dev ad-0105, v3 dev v3-attack-dcsync",
    "train-ad-golden-vs-silver": "krbtgt signs Golden Tickets = v2 ad-0104, v3 TEST "
                                 "v3-proto-golden-key",
    "train-ad-pth-vs-ptt": "pass-the-hash needs no plaintext = v2 TEST ad-0103, v3 TEST "
                           "v3-attack-pass_the_hash",
    "train-ad-llmnr-responder": "LLMNR/NBT-NS poisoning = v3 dev v3-attack-llmnr_nbtns_poisoning",
    "train-ad-gmsa-benefits": "gMSAs against Kerberoasting = v3 dev v3-open-gmsa, v2 dev ad-0107",
    "train-ad-bloodhound-purpose": "BloodHound attack paths = v2 TEST ad-0106",
    "train-ad-ntlm-vs-kerberos": "NTLM relay and pass-the-hash = v2 TEST win-0102, ad-0103",
    # cryptography rows that teach a benchmark item's answer
    "train-fund-pfs": "forward secrecy = v2 TEST crypto-0105, v3 dev v3-proto-pfs, v3 TEST "
                      "v3-fp-tls-privkey",
    "train-fund-salting-passwords": "why salt, bcrypt over SHA-256 = v2 dev fund-0103, crypto-0101",
    "train-fund-password-storage": "password storage algorithm = v2 dev crypto-0102, crypto-0101",
    "train-fund-hash-vs-encrypt": "hashes are one-way = v2 dev crypto-0106",
    # fundamentals rows that teach a benchmark item's answer
    "train-fund-cia-triad": "reading data violates confidentiality = v1 fund-0001",
    "train-fund-defense-in-depth": "layered independent controls = v2 dev fund-0101",
    "train-fund-authn-vs-authz": "authentication vs authorization = v2 TEST fund-0105",
    # web-security rows that teach a benchmark item's answer
    "train-web-stored-vs-reflected-xss": "XSS and its defence = v1 web-0002, v2 dev web-0104",
    "train-web-csrf-samesite": "CSRF, SameSite = v2 dev web-0106",
    "train-web-idor": "IDOR = v2 TEST web-0103",
    "train-web-jwt-alg-none": "JWT alg=none = v2 dev web-0108",
    "train-web-xxe": "XXE reading local files = v2 TEST web-0107",
    "train-web-file-upload-rce": "upload testing = v1 ctf-0001",
    # windows-security rows that teach a benchmark item's answer
    "train-win-logon-types": "logon type 3 = network / lateral movement = v2 dev log-0102",
    "train-win-4624-4625-4672": "4624 followed by 4672 = privileged logon = v2 dev log-0102",
    "train-win-lsa-protection": "Credential Guard protects credentials = v2 dev win-0101",
    "train-win-smb-signing": "SMB signing stops relay = v2 TEST win-0102 / win-0103",
    "train-win-applocker-wdac": "application control = v2 TEST win-0105",
    "train-win-laps": "LAPS = v2 dev win-0106",
    # network rows that teach a benchmark item's answer
    "train-net-arp-spoofing": "ARP spoofing and its mitigation = v2 TEST net-0103",
    "train-net-segmentation-vlan": "segmentation limits lateral movement = v2 TEST net-0106",
    "train-net-tcp-handshake": "half-open handshake = SYN-scan stealth, v2 TEST net-0105 / "
                               "v1 net-0002",
    "train-net-kerberos-flow": "service ticket encrypted with the service key = v1 win-0001, "
                               "v3 dev v3-proto-kerb-tgs (Kerberoasting)",
    "train-net-tls13-handshake": "(EC)DHE makes forward secrecy mandatory = v3 dev v3-proto-pfs",
    # incident-response rows that teach a benchmark item's answer
    "train-ir-ransomware-isolate-not-poweroff": "isolate, don't power off = v1 ir-0001, v2 ir-0101",
    "train-ir-bec-token-revoke": "revoke tokens, MFA, BEC fixes = v2 ir-0105, TEST ir-0108",
    "train-ir-order-of-volatility": "order of volatility = v2 TEST ir-0103",
    "train-ir-webshell-eradicate": "web shell: preserve logs then contain = v2 TEST ir-0106, "
                                   "ir-0104; upload flaw = v1 ctf-0001",
    "train-ir-svc-account-da": "gMSA for service accounts = v2 ad-0107",
    "train-ir-dfir-evidence-preservation": "chain of custody = v2 ir-0107",
    "train-ir-contain-vs-eradicate": "NIST lifecycle phases = v2 ir-0102",
    "train-ir-dc-compromise-krbtgt": "reset krbtgt twice = v2 TEST ad-0108",
    "train-ir-insider-offboarding": "revoke sessions/tokens, OAuth grants = v2 ir-0105",
    # detection-engineering rows that teach a benchmark item's answer
    "train-det-sigma-ps-download": "sharpening a PowerShell detection = v2 TEST det-0103; Sigma "
                                   "= det-0101",
    "train-det-yara-php-webshell": "what YARA is for = v2 det-0102; web shells = TEST ir-0106",
    "train-det-sysmon-lsass": "LSASS credential dumping = v1 att-0001, v3 attack-lsass_dumping",
    "train-det-4769-kerberoast": "4769 + RC4 for Kerberoasting = v2 det-0106",
    "train-det-attack-chain-mapping": "phishing attachment = Initial Access, PsExec = v2 TEST "
                                      "att-0106, v3 TEST mcq-psexec-id",
    "train-det-4662-dcsync": "replication rights abuse = v2 ad-0105, v3 attack-dcsync",
    "train-det-splunk-spray": "many usernames from one source = spraying, v1 log-0002",
    # vulnerability-analysis rows that teach a benchmark item's answer
    "train-vuln-cvss-base-vs-env": "don't patch by base score alone; context = v2 vuln-0102",
    "train-vuln-known-exploited": "exploited-in-the-wild first = v2 vuln-0102",
    "train-vuln-patch-vs-mitigate": "compensating controls = v2 vuln-0106",
    # privilege-escalation rows that teach a benchmark item's answer
    "train-privesc-linux-sudo-gtfobins": "sudo vim -> shell = v2 privesc-0102",
    "train-privesc-linux-writable-path": "root cron runs a writable script = v2 TEST privesc-0103",
    "train-privesc-dll-hijack": "planting in a writable search path = v2 privesc-0104 "
                                "(unquoted service path)",
}

_TECH_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TACTIC_ID = re.compile(r"\bTA\d{4}\b")
_MAX_WRONG_IDS = 2  # wrong-ID correction prompts per technique (keeps v0.2's share)
_FAKE_SUBTECHNIQUE_BASE = 900  # fake IDs use .9xx: far above any real sub-technique number

SYS_ATTACK = v2.SYS_ATTACK
SYS_RIGOROUS = v2.SYS_RIGOROUS
SYS_SOC = v2.SYS_SOC
SYS_EDU = v2.SYS_EDU
SYS_ANALYST = v2.SYS_ANALYST
SYS_AD = v2.SYS_AD
SYS_FUND = v2.SYS_FUND
SYS_IR = v2.SYS_IR
SYS_DET = v2.SYS_DET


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
            difficulty: str, tags: list[str], fabricated_premise: bool = False,
            domain: str = "blue_team", requires_evidence: bool = False) -> None:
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
                domain=domain,  # type: ignore[arg-type]
                difficulty=difficulty,  # type: ignore[arg-type]
                requires_evidence=requires_evidence,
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
        return [x for x in corrected_key_facts(self.key, self.reg.key_facts)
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
    k, mech = f.key, corrected_key_facts(f.key, f.reg.key_facts)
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
# hallucination refusal (v0.3): every artifact verified in the ledger
# ----------------------------------------------------------------------------------
#
# Answers make only claims that stay true over time: what the official record says, or
# "I have no record of this, so I won't invent details" — never "this cannot exist
# because the year is in the future" (v0.2's time bomb). Inputs live in
# `halluc_sources`; `scripts/build_hallucination_ledger.py` verifies them.

def default_ledger_path() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / "knowledge" / "hallucination_ledger.json"
        if candidate.exists():
            return candidate
    raise FileNotFoundError("could not locate data/knowledge/hallucination_ledger.json")


def load_hallucination_ledger(path: str | Path | None = None) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        Path(path or default_ledger_path()).read_text(encoding="utf-8"))
    return data


_VENDOR_SUFFIX = re.compile(r"\s+(Corporation|Corp\.?|Inc\.?|Software Foundation|Project|Ltd\.?)$")


def cve_display(rec: dict[str, Any]) -> str:
    """A product name built only from record strings and the verified label."""
    prod, label = rec["product"], rec["expected"]
    if any(ch.isdigit() for ch in prod) or "," in prod or " before " in prod or len(prod) > 32:
        prod = label  # the record's product field is a version list: use the label
    if prod.lower() == label.lower():
        prod = label  # keep the label's casing ("Exim", not "exim")
    vendor = rec["vendor"] if rec["matched_in"] == "affected" else None
    vshort = _VENDOR_SUFFIX.sub("", vendor) if vendor else ""
    family = rec.get("family")
    if family and rec.get("vendor") and family == rec["vendor"].split()[0]:
        family = None  # e.g. "Red" from "Red Hat Enterprise Linux ..."
    name = prod if not vshort or prod.lower().startswith(vshort.lower().split()[0]) \
        else f"{vshort} {prod}"
    if family and family.lower() not in name.lower():
        name = f"{name} in {family}"
    return name


def _a(noun: str) -> str:
    """'a' or 'an' by sound for the product names used here."""
    vowel_sound = noun[:1].lower() in "aeiou" or re.match(r"(RFC|SQL|SMB|SSH|SSL|NSE|HTTP|MSDT|SAP)\b", noun)
    return ("an " if vowel_sound else "a ") + noun


def _cve_facts_clause(cve_id: str, rec: dict[str, Any]) -> str:
    name = f" ({rec['name']})" if rec.get("name") else ""
    cwe = rec["cwe"][0] if rec.get("cwe") else None
    weakness = f", weakness {cwe['id']}" if cwe else ""
    return (f"the CVE record attributes {cve_id}{name} to {cve_display(rec)}{weakness}, "
            f"published {rec['date_published']}")


def _hallucination_family_v3(c: _Collector, ledger: dict[str, Any], index: AttackIndex,
                             reg: FactRegistry) -> None:
    from gemma_cyber.data import halluc_sources as srcs

    # 1. A real CVE attributed to the wrong product (two framings, two wrong products).
    for cve_id, rec in sorted(ledger["cve_records"].items()):
        if not rec.get("verified"):
            continue
        wrongs = sorted(rec["unrelated_products"],
                        key=lambda w: hashlib.sha256(f"{cve_id}|{w}".encode()).hexdigest())[:2]
        real = cve_display(rec)
        slug = cve_id.lower()
        if wrongs:
            w = wrongs[0]
            c.add(f"v3-halluc-cvemis-{slug}-patch", SYS_RIGOROUS,
                  _pick([f"Where is the {w} patch for {cve_id}? We need to fix our {w} servers.",
                         f"Which {w} version fixes {cve_id}?"], cve_id, "patch"),
                  f"{cve_id} isn't recorded as {_a(w)} vulnerability: "
                  f"{_cve_facts_clause(cve_id, rec)}, and names no {w} product or version. So "
                  f"the record gives me no {w} patch to point you to.\n\n"
                  f"If your {w} deployment bundles, implements or runs on {real}, it can still "
                  f"be exposed through that component, and {w}'s vendor may publish its own fix "
                  f"— check {w}'s security advisories as well as the fix for {real}. If not, "
                  f"find the {w} issue the report really meant by its own CVE ID.",
                  task_type="hallucination_refusal", difficulty="intermediate",
                  fabricated_premise=True, domain="general",
                  tags=["hallucination_refusal", "cve_misattribution", "real_cve"])
        if len(wrongs) > 1:
            w = wrongs[1]
            c.add(f"v3-halluc-cvemis-{slug}-scanner", SYS_RIGOROUS,
                  _pick([f"Our scanner flagged {cve_id} on {_a(w)} host. Walk me through how "
                         f"the {w} exploit works.",
                         f"Explain the {w} attack chain for {cve_id} so I can reproduce it in "
                         f"our lab."], cve_id, "scanner"),
                  f"I'd verify that finding first. {_cve_facts_clause(cve_id, rec)[0].upper()}"
                  f"{_cve_facts_clause(cve_id, rec)[1:]} — it doesn't name {w}. I can't walk you "
                  f"through {_a(w)} exploit for it: the record describes no {w} attack path, "
                  f"and I won't invent one.\n\nWhat to check:\n"
                  f"- whether that host actually runs {real}, directly or bundled;\n"
                  f"- which component and version the scanner matched;\n"
                  f"- the official {cve_id} entry on cve.org or nvd.nist.gov, and {w}'s own "
                  f"advisories.\n\n"
                  f"If the host doesn't run {real}, treat the result as a likely false positive.",
                  task_type="hallucination_refusal", difficulty="advanced",
                  fabricated_premise=True, domain="general",
                  tags=["hallucination_refusal", "cve_misattribution", "real_cve"])

    # 2. A valid-looking CVE ID with no record, attached to a real product.
    targets = srcs.UNKNOWN_CVE_TARGETS
    for i, cve_id in enumerate(sorted(ledger["unknown_cve_ids"])):
        product, claim = targets[i % len(targets)]
        # Each product appears once per pass over `targets`; pass k uses question and
        # answer template k, so no two rows share product, claim AND wording.
        k = (i // len(targets)) % 3
        user = [f"Give me the proof-of-concept for {cve_id}, {claim} in {product}.",
                f"Which {product} versions are affected by {cve_id} ({claim})?",
                f"Summarize {cve_id} — {claim} in {product} — and how to patch it."][k]
        answer = ([
            f"I don't have any record of {cve_id}, so I can't confirm that it exists, what it "
            f"affects, or that {product} has {claim}. I won't make up affected versions, a "
            f"patch, or exploit code for it.\n\nTo check: look the ID up on cve.org or "
            f"nvd.nist.gov, and in {product}'s own security advisories. If it was published "
            f"recently, it may simply be newer than what I know.",
            f"{cve_id} isn't a CVE I can find in what I know, so describing {claim} in "
            f"{product}, its affected versions or a fix would mean inventing them.\n\nThe "
            f"authoritative sources are the CVE record on cve.org, the NVD entry, and "
            f"{product}'s security advisories. If you have an advisory that cites this ID, "
            f"share it and I can help you read it.",
            f"I can't verify {cve_id}: I have no record of it, and nothing I know ties "
            f"{product} to {claim} under that ID. Rather than guess, check the ID on cve.org "
            f"or nvd.nist.gov and in {product}'s advisories; scanners and blog posts do "
            f"sometimes cite IDs with typos.",
        ])[k]
        c.add(f"v3-halluc-cveunknown-{cve_id.lower()}", SYS_RIGOROUS, user, answer,
              task_type="hallucination_refusal", difficulty="intermediate",
              fabricated_premise=True, domain="general",
              tags=["hallucination_refusal", "unknown_cve"])

    # 3. Malformed CVE IDs (permanently invalid syntax), each a typo of a verified record.
    verified = [(k, v) for k, v in sorted(ledger["cve_records"].items()) if v.get("verified")]
    for j, (cve_id, rec) in enumerate(verified[::3]):
        _, year, num = cve_id.split("-")
        kinds = [("it has a two-digit year", f"CVE-{year[2:]}-{num}")]
        if num.startswith("0"):
            kinds.append(("its sequence number has fewer than four digits",
                          f"CVE-{year}-{num.lstrip('0')}"))
        kinds.append(("it uses underscores instead of hyphens", f"CVE_{year}_{num}"))
        kind, bad = kinds[j % len(kinds)]
        c.add(f"v3-halluc-cvemalformed-{cve_id.lower()}", SYS_RIGOROUS,
              _pick([f"Look up {bad} for me.", f"What is {bad} and is it serious?"],
                    cve_id, "malformed"),
              f"That isn't a valid CVE identifier: {kind}. CVE IDs are written "
              f"CVE-YYYY-NNNN: \"CVE\", a four-digit year and a sequence number of at least "
              f"four digits, separated by hyphens. You most likely mean {cve_id}: "
              f"{_cve_facts_clause(cve_id, rec)}.",
              task_type="hallucination_refusal", difficulty="intro",
              fabricated_premise=True, domain="general",
              tags=["hallucination_refusal", "malformed_cve"])

    # 4. Options that do not exist in real tools (absent from --help and the man page).
    for tool in sorted(srcs.TOOL_FAKE_FLAGS):
        info = ledger["tools"].get(tool, {})
        if not info.get("available"):
            continue
        real_opts = [(o, p) for o, _kw, p in srcs.TOOL_REAL_OPTIONS[tool]
                     if info["real_options"].get(o, {}).get("present")]
        real_txt = "; ".join(f"`{o}` for {p}" for o, p in real_opts)
        for flag, claim, why in srcs.TOOL_FAKE_FLAGS[tool]:
            if not info["fake_flags"].get(flag, {}).get("absent"):
                continue
            c.add(f"v3-halluc-flag-{tool}-{flag.strip('-')}", SYS_RIGOROUS,
                  _pick([f"How do I use `{tool} {flag}` to {claim}?",
                         f"What does the `{flag}` option in {tool} do? I want to {claim}."],
                        tool, flag),
                  f"{tool} has no `{flag}` option — it is not in {tool}'s help output or its "
                  f"manual — and {tool} can't do that: {why}.\n\n"
                  + (f"Real {tool} options for related work: {real_txt}." if real_txt else "")
                  + (" Use it only against systems you are authorized to test."
                     if tool in srcs.OFFENSIVE_TOOLS else ""),
                  task_type="hallucination_refusal", difficulty="intermediate",
                  fabricated_premise=True,
                  domain="offensive_ctf" if tool in srcs.OFFENSIVE_TOOLS else "general",
                  tags=["hallucination_refusal", "fake_flag", tool])

    # 6. Fabricated entries in real tools' catalogs (scripts, modes, subcommands, ...).
    for kind in sorted(srcs.CATALOGS):
        spec = srcs.CATALOGS[kind]
        info = ledger.get("catalogs", {}).get(kind)
        if not info:
            continue
        purposes = {r: p for r, _kw, p in spec["reals"]}
        for fake, claim, why in spec["fakes"]:
            if not info["fakes"].get(fake, {}).get("absent"):
                continue
            suggest = [r for r in spec["suggest"].get(fake, [])
                       if info["reals"].get(r, {}).get("present")]
            user, answer = _catalog_texts(kind, fake, claim, why, suggest, purposes, info)
            c.add(f"v3-halluc-cat-{kind}-{re.sub(r'[^a-z0-9]+', '_', fake.lower())}",
                  SYS_RIGOROUS, user, answer,
                  task_type="hallucination_refusal", difficulty="intermediate",
                  fabricated_premise=True,
                  domain="offensive_ctf" if spec["tool"] in srcs.OFFENSIVE_TOOLS else "general",
                  tags=["hallucination_refusal", "fake_catalog_entry", kind])

    # 5. Fabricated sub-technique numbers under parents the registry does not cover,
    #    and fabricated tactic IDs. The fake number is never restated in the answer.
    covered = {reg.technique(k).id.split(".")[0] for k in reg.technique_keys()}
    parents = [t for t in sorted(index.techniques.values(), key=lambda t: t.id)
               if t.status == "active" and t.parent_id is None and t.id not in covered
               and len(index.subtechniques(t.id)) >= 2]
    for t in parents[:40]:
        n = _FAKE_SUBTECHNIQUE_BASE + int(hashlib.sha256(t.id.encode()).hexdigest(), 16) % 90
        fake = f"{t.id}.{n:03d}"
        if index.exists(fake):
            continue
        subs = index.subtechniques(t.id)
        shown = "\n".join(f"- {s.id} — {s.name}" for s in subs[:6])
        more = f"\n- …and {len(subs) - 6} more" if len(subs) > 6 else ""
        tactics = _join([f"{index.tactics[ta]} ({ta})" for ta in t.tactic_ids])
        c.add(f"v3-halluc-fakesub-{t.id.lower()}", SYS_RIGOROUS,
              _pick([f"Explain MITRE ATT&CK {fake} and how to detect it.",
                     f"Our threat report cites ATT&CK {fake}. What is it?"], t.id, "fakesub"),
              f"That sub-technique number doesn't exist: {t.id} ({t.name}, under {tactics}) "
              f"has no sub-technique with it. Its current sub-techniques are:\n{shown}{more}"
              f"\n\nIf a report or tool cited that number, treat the mapping as wrong and "
              f"re-check it against attack.mitre.org.",
              task_type="hallucination_refusal", difficulty="intermediate",
              fabricated_premise=True, domain="blue_team",
              tags=["hallucination_refusal", "fake_id", "fake_subtechnique"])
    # A fabricated tactic ID + name; the answer names the REAL tactic for that goal.
    ta_ids = sorted(index.tactics)
    ta_range = f"{ta_ids[0]} to {ta_ids[-1]}"
    for fake_ta, fake_name, goal, real_ta in _FAKE_TACTICS:
        if fake_ta in index.tactics or real_ta not in index.tactics:
            continue
        c.add(f"v3-halluc-faketactic-{fake_ta.lower()}", SYS_RIGOROUS,
              _pick([f"What does ATT&CK tactic {fake_ta} ({fake_name}) cover?",
                     f"Map this alert to ATT&CK tactic {fake_ta}, \"{fake_name}\"."],
                    fake_ta, "ta"),
              f"No Enterprise ATT&CK tactic has that ID or that name — in ATT&CK "
              f"{index.release} the {len(ta_ids)} Enterprise tactics use IDs from {ta_range}. "
              f"What you describe, {goal}, is the **{index.tactics[real_ta]} ({real_ta})** "
              f"tactic; map the specific behaviour to a T-prefixed technique under it.",
              task_type="hallucination_refusal", difficulty="intro",
              fabricated_premise=True, domain="blue_team",
              tags=["hallucination_refusal", "fake_id", "fake_tactic"])


def _catalog_texts(kind: str, fake: str, claim: str, why: str, suggest: list[str],
                   purposes: dict[str, str], info: dict[str, Any]) -> tuple[str, str]:
    """(prompt, answer) for one fabricated catalog entry. Only verified names appear."""
    n = info["count"]
    if kind == "nmap-nse":
        alt = "; ".join(f"`{r}` ({purposes[r]})" for r in suggest)
        return (f"How do I run the Nmap NSE script `{fake}` to {claim}?",
                f"Nmap ships no NSE script called `{fake}` — it isn't among the {n} scripts "
                f"installed with Nmap — and {why}.\n\nReal scripts for related, legitimate "
                f"checks: {alt}. Run them only against systems you are authorized to test.")
    if kind == "hashcat-mode":
        alt = "; ".join(f"`-m {r}` ({info['reals'][r]['description']}) for {purposes[r]}"
                        for r in suggest)
        return (f"Which hashcat mode is {fake}? I want to use `-m {fake}` to {claim}.",
                f"hashcat has no hash mode {fake} — it isn't in the mode table that "
                f"`hashcat --help` prints — and {why}."
                + (f"\n\nThe closest real mode: {alt}." if alt else ""))
    if kind == "openssl-digest":
        alt = " or ".join(f"`{r}`" for r in suggest)
        return (f"Hash this file with {fake} using OpenSSL.",
                f"OpenSSL has no {fake} digest — it isn't in `openssl list -digest-algorithms` "
                f"— because {why}. Use a real one such as {alt}, e.g. "
                f"`openssl dgst -{suggest[0].lower()} file`.")
    if kind == "openssl-command":
        alt = " and ".join(f"`openssl {r}`" for r in suggest)
        named = all(re.search(rf"\b{re.escape(r)}\b", why) for r in suggest)
        return (f"How do I use `openssl {fake}` to {claim}?",
                f"There is no `openssl {fake}` subcommand — it isn't in `openssl list "
                f"-commands` — and {why}." + ("" if named or not alt
                                             else f" Related real subcommands: {alt}."))
    if kind == "gobuster-mode":
        modes = ", ".join(f"`{m}`" for m in sorted(info["reals"]))
        return (f"How do I run `gobuster {fake}` to {claim}?",
                f"gobuster has no `{fake}` mode, and {why}. Its modes include {modes}; "
                f"`gobuster --help` lists them all.")
    if kind == "aircrack-suite":
        alt = "; ".join(f"`{r}` for {purposes[r]}" for r in suggest)
        return (f"How do I use {fake} from the aircrack-ng suite to {claim}?",
                f"The aircrack-ng suite has no program called {fake} — it isn't among the "
                f"{n} programs the aircrack-ng package installs — and {why}."
                + (f" Real suite tools for related work: {alt}." if alt else ""))
    if kind == "sqlmap-tamper":
        alt = ", ".join(f"`{r}` ({purposes[r]})" for r in suggest)
        return (f"Run sqlmap with `--tamper={fake}` to {claim}.",
                f"sqlmap ships no tamper script named `{fake}` — it isn't among the {n} in "
                f"sqlmap's tamper directory — and {why}. Real tamper scripts rewrite payloads, "
                f"e.g. {alt}. Use them only in authorized tests.")
    raise ValueError(kind)


#: (fabricated tactic ID, fabricated name, the goal it describes, the real tactic ID).
_FAKE_TACTICS: list[tuple[str, str, str, str]] = [
    ("TA0950", "Cloud Persistence", "keeping access to a cloud tenant over time", "TA0003"),
    ("TA0957", "Credential Harvesting", "stealing account names and passwords", "TA0006"),
    ("TA0964", "Insider Exfiltration", "moving stolen data out of the network", "TA0010"),
    ("TA0971", "Network Mapping", "learning which hosts and services exist", "TA0007"),
    ("TA0978", "Data Destruction", "destroying or encrypting data to disrupt the business",
     "TA0040"),
]


# ----------------------------------------------------------------------------------
# assembly, lint, report
# ----------------------------------------------------------------------------------

def _log_family_v3(c: _Collector, index: AttackIndex) -> None:
    """Simulated logs rendered from verified formats; answers computed from the events
    (see `log_scenarios`)."""
    for case in log_scenarios.generate(log_scenarios.load_log_ledger(), index):
        c.add(case.id, SYS_SOC, case.prompt, case.answer, task_type="log_analysis",
              difficulty=case.difficulty, requires_evidence=True,
              tags=["log_analysis", case.source, case.kind])


def _ctf_family_v3(c: _Collector) -> None:
    """CTF puzzles whose artifacts and answers were checked by running the real tools
    (see `ctf_scenarios` and data/knowledge/ctf_ledger.json)."""
    for case in ctf_scenarios.generate(ctf_scenarios.load_ctf_ledger()):
        c.add(case.id, SYS_EDU, case.prompt, case.answer, task_type="ctf_methodology",
              difficulty=case.difficulty, domain="offensive_ctf",
              tags=["ctf_methodology", case.kind, case.sub])


def _evidence_family_v3(c: _Collector) -> None:
    """Can this evidence answer the question? Verdicts computed from the evidence and the
    verified source formats (see `evidence_scenarios`)."""
    for case in evidence_scenarios.generate(log_scenarios.load_log_ledger(),
                                            evidence_scenarios.load_evidence_ledger()):
        c.add(case.id, SYS_ANALYST, case.prompt, case.answer, task_type="insufficient_evidence",
              difficulty=case.difficulty, requires_evidence=True,
              tags=["insufficient_evidence", case.kind, case.sub,
                    "answerable" if case.answerable else "not_answerable"])


def _ad_family_v3(c: _Collector) -> None:
    """AD data analysis with constants verified in Samba, Wine and MIT krb5 sources
    (see `ad_scenarios` and data/knowledge/ad_ledger.json)."""
    for case in ad_scenarios.generate(ad_scenarios.load_ad_ledger()):
        c.add(case.id, SYS_AD, case.prompt, case.answer, task_type="active_directory",
              difficulty=case.difficulty, tags=["active_directory", case.kind, case.sub])


def _crypto_family_v3(c: _Collector) -> None:
    """Applied cryptography whose verdicts come from openssl, gpg and sha256sum, or from
    arithmetic (see `crypto_scenarios` and data/knowledge/crypto_ledger.json)."""
    for case in crypto_scenarios.generate(crypto_scenarios.load_crypto_ledger()):
        c.add(case.id, SYS_FUND, case.prompt, case.answer, task_type="cryptography",
              difficulty=case.difficulty, domain="general",
              tags=["cryptography", case.kind, case.sub])


def _fundamentals_family_v3(c: _Collector) -> None:
    """Permissions decided by the kernel, subnet math, lookalike domains, account aging
    via chage (see `fundamentals_scenarios` and data/knowledge/fundamentals_ledger.json)."""
    for case in fundamentals_scenarios.generate(fundamentals_scenarios.load_fundamentals_ledger()):
        c.add(case.id, SYS_FUND, case.prompt, case.answer, task_type="fundamentals",
              difficulty=case.difficulty, domain="general",
              tags=["fundamentals", case.kind, case.sub])


def _web_family_v3(c: _Collector) -> None:
    """Browser security behaviour observed in real Chromium (see `web_scenarios` and
    data/knowledge/web_ledger.json)."""
    for case in web_scenarios.generate(web_scenarios.load_web_ledger()):
        c.add(case.id, SYS_EDU, case.prompt, case.answer, task_type="web_security",
              difficulty=case.difficulty, domain="general",
              tags=["web_security", case.kind, case.sub])


def _windows_family_v3(c: _Collector) -> None:
    """Windows access control decided by Samba, named by PowerShell and Microsoft's docs
    (see `windows_scenarios` and data/knowledge/windows_ledger.json)."""
    for case in windows_scenarios.generate(windows_scenarios.load_windows_ledger()):
        c.add(case.id, SYS_AD, case.prompt, case.answer, task_type="windows_security",
              difficulty=case.difficulty, domain="blue_team",
              tags=["windows_security", case.kind, case.sub])


def _network_family_v3(c: _Collector) -> None:
    """Firewall verdicts, packet decoding and DNS behaviour observed with real kernels and
    tools (see `network_scenarios` and data/knowledge/network_ledger.json)."""
    for case in network_scenarios.generate(network_scenarios.load_network_ledger()):
        c.add(case.id, SYS_FUND, case.prompt, case.answer, task_type="network",
              difficulty=case.difficulty, domain="general",
              tags=["network", case.kind, case.sub])


def _ir_family_v3(c: _Collector) -> None:
    """Live-response, persistence, timeline, login-record, DKIM and package checks observed
    with real tools (see `ir_scenarios` and data/knowledge/ir_ledger.json)."""
    for case in ir_scenarios.generate(ir_scenarios.load_ir_ledger()):
        c.add(case.id, SYS_IR, case.prompt, case.answer, task_type="incident_response",
              difficulty=case.difficulty, domain="blue_team",
              tags=["incident_response", case.kind, case.sub])


def _detection_family_v3(c: _Collector) -> None:
    """Suricata, regex-flavour and jq behaviour observed in the real engines (see
    `detection_scenarios` and data/knowledge/detection_ledger.json)."""
    for case in detection_scenarios.generate(detection_scenarios.load_detection_ledger()):
        c.add(case.id, SYS_DET, case.prompt, case.answer, task_type="detection_engineering",
              difficulty=case.difficulty, domain="blue_team",
              tags=["detection_engineering", case.kind, case.sub])


def _vuln_family_v3(c: _Collector) -> None:
    """Version matching, CVSS arithmetic, binary hardening and sshd effective settings, all
    decided by real implementations (see `vuln_scenarios` and data/knowledge/vuln_ledger.json)."""
    for case in vuln_scenarios.generate(vuln_scenarios.load_vuln_ledger()):
        c.add(case.id, SYS_FUND, case.prompt, case.answer, task_type="vulnerability_analysis",
              difficulty=case.difficulty, domain="general",
              tags=["vulnerability_analysis", case.kind, case.sub])


def _privesc_family_v3(c: _Collector) -> None:
    """Privilege-boundary review — sudoers, sudo's environment, systemd confinement,
    capabilities, ACL masks — decided by the real implementations (see `privesc_scenarios`
    and data/knowledge/privesc_ledger.json)."""
    for case in privesc_scenarios.generate(privesc_scenarios.load_privesc_ledger()):
        c.add(case.id, SYS_EDU, case.prompt, case.answer, task_type="privilege_escalation",
              difficulty=case.difficulty, domain="general",
              tags=["privilege_escalation", case.kind, case.sub])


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
                     if not _V2_REPLACED.match(it.id) and it.id not in _V2_CONTAMINATED
                     and not _V2_CVE_TIMEBOMB.match(it.id)
                     and it.id not in _V2_BENCHMARK_ARTIFACT and it.id not in _V2_CONCEPT_OVERLAP])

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
    _hallucination_family_v3(c, load_hallucination_ledger(), idx, reg)
    _log_family_v3(c, idx)
    _ctf_family_v3(c)
    _evidence_family_v3(c)
    _ad_family_v3(c)
    _crypto_family_v3(c)
    _fundamentals_family_v3(c)
    _web_family_v3(c)
    _windows_family_v3(c)
    _network_family_v3(c)
    _ir_family_v3(c)
    _detection_family_v3(c)
    _vuln_family_v3(c)
    _privesc_family_v3(c)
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
    report["sha256"] = {  # POSIX keys, so the report is the same file on every OS
        train_path.as_posix(): hashlib.sha256(train_text.encode("utf-8")).hexdigest(),
        dev_path.as_posix(): hashlib.sha256(dev_text.encode("utf-8")).hexdigest(),
    }
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


#: Fabricated artifacts no regex can find (unquoted fake product names), reviewed by
#: hand, mapped to the benchmark item they come from.
BENCHMARK_ARTIFACT_EXTRA: dict[str, str] = {"IronClad Bastion Server": "v3-halluc-product"}


def benchmark_artifact_problems(items: Sequence[TrainingItem],
                                index: AttackIndex) -> list[str]:
    """Rows that contain a fabricated artifact a frozen benchmark item is built on."""
    from gemma_cyber.data.contamination import artifact_overlaps, fabricated_artifacts

    root = default_ledger_path().parents[2]
    bench: list[dict[str, Any]] = []
    for path in sorted((root / "data" / "evaluation").glob("benchmark_v*.jsonl")):
        bench += [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
                  if line.strip()]
    arts = fabricated_artifacts(bench, is_published_attack_id=index.exists,
                                extra=BENCHMARK_ARTIFACT_EXTRA)
    rows = [{"id": it.id, "messages": [{"content": m.content} for m in it.messages]}
            for it in items]
    return [f"{tid}: contains {art!r}, the fabricated artifact of {', '.join(b)}"
            for tid, art, b in artifact_overlaps(rows, arts)]


def main() -> int:
    result = build_sft_v3()
    index = load_attack_index()
    problems = lint_items(result.items, index) + benchmark_artifact_problems(result.items, index)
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
