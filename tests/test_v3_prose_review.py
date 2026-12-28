"""Regressions for the hand-written answer prose of sft_v0.3 (review pass, 2026-12-28).

Tool output in the rows is verified by each family's ledger; these tests pin the prose
review: every finding is listed with the text that was wrong and the text that replaced
it, and the claims that can be re-derived from the prompt are re-derived here.
"""

from __future__ import annotations

import re
from functools import lru_cache

import pytest

from gemma_cyber.data.builder_v3 import (
    REVIEWED_FACT_CORRECTIONS,
    BuildResult,
    build_sft_v3,
)
from gemma_cyber.knowledge.facts import load_fact_registry


@lru_cache(maxsize=1)
def _build() -> BuildResult:
    return build_sft_v3()


def _rows(prefix: str) -> list:
    rows = [i for i in _build().items if i.id.startswith(prefix)]
    assert rows, prefix
    return rows


# (row-id prefix, text that must be gone, text that must be there) — one per finding.
FINDINGS: list[tuple[str, str, str]] = [
    ("v3-vuln-ver-dpkg-revision", "six builds behind", "still behind the fix"),
    ("v3-vuln-cvss-scope-pr-low", "", "PR:L counts 0.68 instead of 0.62"),
    ("v3-privesc-unit-fs-ro", "mounts the whole file system read-only", "`/dev`, `/proc` and `/sys`"),
    ("v3-privesc-cap-sets", "", "set-user-ID-root program"),
    ("v3-det-re-unescaped-dot", "domains anyone can register", "look-alike names"),
    ("v3-fund-net-class-cgnat", "the real source is the public address", "comes from inside a network"),
    ("v3-fund-perm-group-", "is the file's group", "is in the file's group (dev)"),
    ("v3-insuf-source-win4624-console", "who had physical or console", "`runas`"),
    ("v3-crypto-entropy-alnum6", "it falls quickly if anyone can test guesses offline",
     "Adequate only while that rate limit holds"),
    ("v3-web-cookie-delete", "", "before the logout"),
    ("v3-log-web-hydra-", "has the usernames and identify", ""),
    ("v3-log-win-4740-proxied-", "so it is the relay, not the origin", "as its name suggests"),
    ("v3-log-win-localadmin-unexpected-", "is a persistence step", "looks like a persistence step"),
    ("v3-log-win-localadmin-two-accounts-", "is a persistence step", "looks like a persistence step"),
    ("v3-win-sddl-svc-default", "Only SYSTEM and Administrators can change", "Only Administrators"),
    ("v3-win-sddl-file-services", "exactly what a collector needs", ""),
    ("v3-net-fw-reject-default", "the same thing a closed port produces", "answers with a RST"),
    ("v3-net-dns-wildcard-existing", "it has an MX record", "NOERROR with no answer itself says"),
    ("v3-net-dns-axfr-refused", "names 10.20.0.2 only", "evidently admits 10.20.0.2"),
    ("v3-net-dns-truncated", "40-address", ""),
    ("v3-attack-llmnr_nbtns_poisoning-", "can be cracked offline or relayed", "can't be relayed later"),
    ("v3-attack-exfil_cloud-", "paste sites)", "T1567.003"),
    ("v3-attack-sam_dumping-", "(needs SYSTEM)", "backup privilege"),
    ("v3-attack-windows_service-", "to run as SYSTEM at boot", ""),
]


@pytest.mark.parametrize(("prefix", "gone", "present"), FINDINGS, ids=[f[0] for f in FINDINGS])
def test_review_finding_stays_fixed(prefix: str, gone: str, present: str) -> None:
    rows = _rows(prefix)
    texts = [r.messages[1].content + "\n" + r.messages[2].content for r in rows]
    if gone:
        assert not any(gone in t for t in texts), (prefix, gone)
    if present:
        assert any(present in r.messages[2].content for r in rows), (prefix, present)


def test_fact_corrections_match_the_registry_once_each() -> None:
    """Each correction must hit exactly one registry fact, or a registry edit would make
    it silently stop applying. The registry itself is left as it was (builder_v2)."""
    reg = load_fact_registry()
    for key, fixes in REVIEWED_FACT_CORRECTIONS.items():
        facts = reg.attack_techniques[key].key_facts
        for prefix in fixes:
            assert sum(f.startswith(prefix) for f in facts) == 1, (key, prefix)


_SDDL_ACE = re.compile(r"\((A);;([A-Z]+);;;([A-Z]{2})\)")


def test_service_sddl_says_who_can_reconfigure_exactly() -> None:
    """Re-derive from the SDDL in the prompt which trustees hold DC (change config) or SD
    (delete) on the default-style service, and check the answer's summary names only them."""
    row = _rows("v3-win-sddl-svc-default")[0]
    aces = _SDDL_ACE.findall(row.messages[1].content)
    rights = {who: [mask[i:i + 2] for i in range(0, len(mask), 2)] for _, mask, who in aces}
    can_change = {who for who, r in rights.items() if "DC" in r or "SD" in r}
    assert can_change == {"BA"}
    assert "SY" in rights and not {"DC", "SD"} & set(rights["SY"])
    assert "Only Administrators can change or delete the service" in row.messages[2].content


def test_direct_client_prompt_states_there_is_no_proxy() -> None:
    row = _rows("v3-insuf-source-nginx-client-direct")[0]
    assert "no proxy or load balancer in front" in row.messages[1].content
    assert "No proxy sits in front" in row.messages[2].content


def test_unknown_cve_prompts_read_grammatically() -> None:
    for r in _rows("v3-halluc-cveunknown-"):
        assert not re.search(r", the an? ", r.messages[1].content), r.id


# Codex review of 8fccd19 (2026-12-28).
FINDINGS_2: list[tuple[str, str, str]] = [
    ("v3-ir-proc-fake-sshd", "`comm` and `/proc/PID/exe` come from the kernel", "PR_SET_NAME"),
    ("v3-ir-proc-fake-kworker", "shows what was really run", "PR_SET_NAME"),
    ("v3-win-sddl-file-inherited", "= CORP\\Finance", "resolve it in the directory"),
    ("v3-net-pkt-icmp-admin", "refused the TCP SYN", "flags aren't visible"),
]


@pytest.mark.parametrize(("prefix", "gone", "present"), FINDINGS_2, ids=[f[0] for f in FINDINGS_2])
def test_second_review_finding_stays_fixed(prefix: str, gone: str, present: str) -> None:
    test_review_finding_stays_fixed(prefix, gone, present)


def test_packet_answers_have_no_empty_fields() -> None:
    for r in _rows("v3-net-pkt-"):
        a = r.messages[2].content
        assert "****" not in a and "``" not in a and not re.search(r"(seq|ack|window) ,", a), r.id


def test_comm_rename_is_proven_by_the_ir_ledger() -> None:
    from gemma_cyber.data import ir_scenarios as ir
    assert ir.load_ir_ledger()["checks"]["proc:comm-is-mutable"]


def test_sudo_sessions_report_commands_not_unseen_effects() -> None:
    """sudo logs that a command ran, not what it changed (Codex review of 309202c)."""
    for r in _rows("v3-log-sudo-session-"):
        a = r.messages[2].content
        assert "SSH in as root from now on" not in a and "runs as root at every boot" not in a, r.id
        if "**Suspicious entries**" in a:
            assert "not whether it worked or what it changed" in a, r.id


def test_unreviewed_key_login_does_not_assert_a_file_change() -> None:
    """An accepted unknown key shows some key source authorizes it, not which one changed:
    sshd also reads authorized_keys2 and may use AuthorizedKeysCommand (Codex, ffb07b0)."""
    rows = [r for r in _rows("v3-log-ssh-key-") if "is not the one on file" in r.messages[2].content]
    assert rows
    for r in rows:
        a = r.messages[2].content
        assert "has been added to" not in a and "classic persistence step" not in a, r.id
        assert "AuthorizedKeysCommand" in a and "sshd -T" in a, r.id


#: row -> (what its answer may no longer claim, what the row must say instead). The prompt
#: never showed the claimed fact (Codex, review of e6e5d4e, and a reread of both families).
UNSTATED = {
    "v3-ir-wtmp-fail-then-success": ("successful password-guessing sequence",
                                     "don't record how a login was authenticated"),
    "v3-ir-wtmp-session": ("UTC here", "this output doesn't say which"),
    "v3-ir-wtmp-clean-shutdown": ("a minute later", "35 seconds later"),
    "v3-net-fw-udp-open": ("The listener echoes", "It depends on the service"),
    "v3-net-dns-axfr-allowed": ("allowed by `allow-transfer`", "The server lets this client do it"),
}


def test_answers_claim_only_what_the_prompt_shows() -> None:
    for rid, (banned, required) in UNSTATED.items():
        [row] = [r for r in _rows(rid) if r.id == rid]
        answer = " ".join(row.messages[2].content.split())
        assert banned not in answer and required in answer, rid
    [udp] = [r for r in _rows("v3-net-fw-udp-open") if r.id == "v3-net-fw-udp-open"]
    assert "a service that sends every datagram back" in udp.messages[1].content


#: Phrases by which an answer reported a run, capture or reading that the prompt never
#: gave (review of 7276a08): training on them teaches a model to claim it ran something.
CLAIMED_RUNS = re.compile(
    r"Captured on the server|\(Checked as |kernel produced exactly|within 2\.5 s|on this system"
    r"|counter reads \d|\bA real handshake|\(packaging \d|\b(?:we|I) (?:ran|tested|measured)\b")


def test_no_answer_reports_a_run_the_prompt_does_not_show() -> None:
    bad = [(r.id, m.group(0)) for r in _rows("v3-")
           if (m := CLAIMED_RUNS.search(r.messages[2].content))]
    assert bad == []


def test_npm_and_unit_answers_use_only_figures_from_the_prompt() -> None:
    npm = [r for r in _rows("v3-vuln-ver-npm-") if "Of the published" in r.messages[2].content]
    assert len(npm) == 3
    for r in npm:
        shown = re.search(r"Published versions: ([^\n]*?)\. `package\.json`", r.messages[1].content)
        assert shown, r.id
        listed = re.search(r"Of the published (.*?), the newest that satisfies `[^`]+` is `([^`]+)`",
                           " ".join(r.messages[2].content.split()))
        assert listed and listed.group(1) == shown.group(1) and f"`{listed.group(2)}`" in shown.group(1), r.id
    units = _rows("v3-privesc-unit-")
    assert len(units) == 5
    for r in units:
        score = re.search(r"\*\*([\d.]+ [A-Z]+)\*\*", r.messages[2].content)
        assert score and f"rates it {score.group(1)}." in r.messages[1].content, r.id
