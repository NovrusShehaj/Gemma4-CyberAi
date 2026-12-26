# sft_v0.3 — training data for exp-003

> **Status: work in progress, not train-ready.** 1,008 rows (827 new, 181 reused from
> v0.2) plus a 44-item held-out dev set. The ATT&CK (310 / 303), hallucination-refusal
> (444 / 444) and log-analysis (141 / 135) families are at target; every other family is
> below target.
> `data/training/sft_v0.3.report.json` says
> `"ready_for_training": false` until every family reaches its target. Do not train
> exp-003 on this file yet.
>
> **ATT&CK release: pinned to v18.1** (owner decision, 2026-12-26; see §3.1 and
> `docs/decisions.md`), the release the registry and the frozen benchmarks assume.

## 1. Build and validate

```bash
python -m gemma_cyber.data.builder_v3        # -> data/training/sft_v0.3.jsonl,
                                             #    data/evaluation/attack_dev_v0.3.jsonl,
                                             #    data/training/sft_v0.3.report.json
python scripts/validate_dataset.py --dataset data/training/sft_v0.3.jsonl \
    --check-contamination data/evaluation/benchmark_v1.jsonl \
    data/evaluation/benchmark_v2.jsonl data/evaluation/benchmark_v3.jsonl
python scripts/verify_fact_registry.py       # registry vs the pinned ATT&CK index
pytest tests/test_builder_v3.py tests/test_attack_index.py tests/test_hallucination_v3.py \
       tests/test_log_family_v3.py
```

The hallucination family reads `data/knowledge/hallucination_ledger.json`. Rebuild it
only when `src/gemma_cyber/data/halluc_sources.py` changes; it needs the network
(official CVE records) and the security tools installed:

```bash
apt-get install nmap hydra john hashcat masscan nikto sqlmap tcpdump gobuster ffuf aircrack-ng
# Minimal images drop man pages; take them from the packages instead:
apt-get download nmap hydra john hashcat masscan nikto sqlmap tcpdump gobuster ffuf aircrack-ng
for f in *.deb; do dpkg-deb -x "$f" pkgs; done
python scripts/build_hallucination_ledger.py --man-root pkgs/usr/share/man
```

The log-analysis family reads `data/knowledge/log_format_ledger.json`. Rebuild it with
`python scripts/build_log_ledger.py` (network, plus `sqlmap` and `hydra` installed) only
when the scenarios need a new format or field.

The build is deterministic; `tests/test_builder_v3.py` fails if the committed files
differ from what the builder produces. The builder refuses to write anything if
`lint_items` finds a problem, or if any row contains a fabricated artifact that a frozen
benchmark item is built on (`benchmark_artifact_problems`, §3.5).

## 2. What changed from v0.2, and why

exp-002r failed every targeted ATT&CK objective
(`experiments/exp-002r-gemma3-cyber-v0.2/RESULTS.md`). In v0.2 each technique was asked
about with **one** prompt template, and only 5 of 44 had a contrastive item.

| Rule | How it is enforced |
|---|---|
| **ATT&CK facts come from MITRE.** IDs, names, tactics, parents, siblings and revocations are read from `data/knowledge/attack_enterprise_index.json`, built from MITRE's STIX bundle. The registry only picks *which* techniques to cover and supplies reviewed aliases and mechanics. | `lint_items`: every ID in an answer is active in the pinned release; techniques not active there are skipped and reported. |
| **Many phrasings per technique**: ID lookup, alias, reverse lookup, tactic, sub-technique structure, behaviour→ID, wrong-ID correction, legacy-ID, fake-ID refusal (≈ 8 rows per technique). | `tests/test_builder_v3.py` |
| **Wrong IDs appear only in the user's turn.** Training masks the prompt (completion-only loss), so the model is never trained to *emit* a wrong ID. Answers give the correct ID and describe the mistaken one by name ("the ID you quoted belongs to…"), never repeating the number. | `lint_items`; `test_the_flagship_correction_never_repeats_the_wrong_id` |
| **No answer about a technique names its known wrong or legacy IDs**, even in passing. Key facts that do are kept out of answers. | `lint_items` |
| **Every tactic MITRE assigns is listed**, not a hand-picked "primary" one. | from the index |
| **Fake IDs use `.9xx` sub-technique numbers** (the highest real one is `.018`), checked absent from the pinned release; also confirmed absent from v20.0. | `test_fake_ids_are_not_published_ids` |
| **A held-out dev set** (`attack_dev_v0.3.jsonl`, `factual` scorer) uses a phrasing never used in training, so checkpoints can be chosen by a scored run rather than validation loss (which picked the wrong checkpoint in exp-002r). | `test_dev_set_is_a_valid_benchmark_with_held_out_phrasing`, `test_a_correct_answer_passes_its_dev_item` |
| **The v0.2 task-type recipe is kept** (`TARGET_SHARE`, ~1,500 rows), so exp-003 still isolates data scale. The ATT&CK change is in *what* the items are, not their share (310 rows vs a 303 target, within 15%). | `test_report_tracks_the_v0_2_recipe_and_blocks_a_skewed_build` |

v0.2 rows replaced by the new family: per-technique `-primary` / `-contrastive` rows
and the Kerberoasting correction (whose answer repeated "T1060").

### 2.1 The hallucination-refusal family

Every "this does not exist" or "that is the wrong product" claim is checked against a
real source by `scripts/build_hallucination_ledger.py`. The builder reads only the ledger.

| Rows | What | Verified against |
|---:|---|---|
| 124 | A **real CVE attributed to the wrong product** (patch request, scanner finding) | the official CVE record (cvelistV5): the product is named in the record; the wrong product never appears in it |
| 72 | A **valid-looking CVE ID that has no record** | cvelistV5 returns 404 (IDs from 2016–2021, so a late publication is unlikely) |
| 21 | A **malformed CVE ID** ("CVE-22-22965") pointing to the real one | CVE ID syntax; the real record |
| 61 | A **non-existent option of a real tool** (17 tools: nmap, hydra, john, hashcat, masscan, nikto, sqlmap, tcpdump, gobuster, ffuf, aircrack-ng, curl, wget, ssh, gpg, dig, tshark) | absent from the tool's `--help` output **and** its man page, and not a prefix of a real long option (or `+option` for dig); every real option the answer suggests is present on a line containing its keyword |
| 35 | A **fabricated entry in a real tool's catalog**: Nmap NSE scripts, hashcat hash modes, OpenSSL digests and subcommands, gobuster modes, aircrack-ng suite programs, sqlmap tamper scripts | absent from the catalog the installed package ships (605 NSE scripts, 477 hashcat modes, `openssl list`, `gobuster --help`, `dpkg -L aircrack-ng` + no Ubuntu package of that name, 69 tampers); every real entry suggested is present (hashcat modes also by name) |
| 40 + 5 | A **fabricated ATT&CK sub-technique number / tactic ID** | absent from the pinned ATT&CK index; the answer lists the real sub-techniques / the real tactic |
| 44 | Fabricated sub-technique numbers next to registry techniques (§2) | as above |
| 37 | Reused v0.2 rows (products, events, standards, RFCs, protocols, other tools) | — |

Fake-option answers say "{tool} can't do that: …", not "the capability isn't real": many
requested features exist elsewhere (NoSQL injection, page screenshots), just not in that
tool. Claims were screened against real capabilities — tshark *can* list cleartext
credentials and decrypt TLS given a key log, Nmap *has* `ftp-brute` — so those were not
used. The "authorized targets only" reminder appears only for offensive tools.

Answers make only claims that stay true over time: what the record says, or "I have no
record of this, so I won't invent details — check cve.org / NVD". None says an ID cannot
exist because of its year (§3.6). Misattribution answers add that a product which
*bundles* the real component can still be exposed through it.

### 2.2 The log-analysis family

116 new rows (`src/gemma_cyber/data/log_scenarios.py`), plus v0.2's 25. Each scenario
builds structured events, renders them into log lines **from formats verified against
their sources**, and computes the answer from the same events. Counts, times, addresses,
outcomes and SIDs in an answer are therefore those of the log in its prompt.

| Source | Scenarios (rows) | What the answer has to get right |
|---|---|---|
| sshd `auth.log` | distributed guessing against one account ± success (10); failures then a success that is a typo, a successful guess, or from a *different* address (12); key-based logins — same key from a new address, an unknown key, routine (9) | which line is the compromise, and that a success from another source is not one |
| sudo | `user NOT in sudoers` attempts; password failures before routine vs sensitive commands (10); sessions mixing routine commands with persistence — root `authorized_keys`, systemd unit, root crontab, UID-0 account, log wiping, download-and-run — or none (12) | exactly which commands are malicious, mapped to the right technique |
| nginx access log | sqlmap by its default agent, with signals computed from the probes (10); Hydra by its http-post-form agent ± a 302 (8); distributed login attempts with browser agents (9) | what the combined format cannot show (response time, POST bodies, usernames) |
| Windows Security | helpdesk 4625 triage by Status/SubStatus (12); 4740 lockout source — stale device, relay server, several hosts (9); 4720 + 4732 new local admin, approved or not, matched by SID (9); 4648 explicit credentials, own vs another person's admin account (6) | field semantics: SubStatus names, logon types, 4740's caller in `TargetDomainName`, 4732's `MemberName` of `-` |

**Verified formats and meanings** (`scripts/build_log_ledger.py`, 25 checks, all must
pass): sshd's printf formats in OpenSSH `auth.c` (and the `ED25519 SHA256:` key suffix,
`sshd_config(5)` keywords); nginx's `combined` format and `$time_local`; sudo's
`user : … ; TTY= ; PWD= ; USER= ; COMMAND=` layout and its failure messages; NTSTATUS
codes and logon types from Wine's copies of the Windows SDK headers (cross-checked in the
tests against Microsoft's documented 4625 codes); Windows event titles, field names and
the field meanings answers rely on from OSSEM-DD; sqlmap's default agent from its own
settings module; Hydra's from its v9.5 http-form source and the installed binary.

**Calibration.** 35% of answers conclude "no attack" or "not established" (a typo, a
routine key login, an approved change, an old password on another device), and 28% say
explicitly what the log does not show.

**Kept clear of the benchmarks** (`RESERVED_FINDINGS`): no scenario teaches a finding a
benchmark item tests — single-source guessing of invalid SSH usernames, a many-user 4625
burst from one host, a privileged type-3 logon at night, Kerberoasting, path traversal,
forced browsing, Office spawning a shell, log injection, SUID/`NOPASSWD` escalation, or
the evidence-interpretation cases. No row reuses a benchmark IP address or account name.
Closest prompt to any benchmark item: Jaccard 0.03 (gate 0.50); most similar answer pair
in the family: 0.80 (near-duplicate threshold 0.90).

`tests/test_log_family_v3.py` re-parses every line with its own grammars, recomputes the
facts and checks them against each answer; deliberately corrupting a count, a success IP,
an NTSTATUS name, a SID, a line's format or an address makes it fail.

## 3. Verification findings (2026-12-26)

### 3.1 The registry matches ATT&CK v18.1, not the current release — pinned to v18.1

`scripts/verify_fact_registry.py` against each release:

| Release | Registry errors | What differs |
|---|---|---|
| **v18.1** (2025) | 2 | two technique names MITRE had already changed (`masquerading`, `remote_access_software`) |
| **v19.0** (Apr 2026) → **v20.0** (Jul 2026, current) | 31 | TA0005 renamed **Defense Evasion → Stealth**; new tactic **TA0112 Defense Impairment**; T1562.001 revoked (→ T1685), T1070.001 revoked (→ T1685.005); T1557.001 renamed *Name Resolution Poisoning and SMB Relay*; Pass the Hash now Lateral Movement only |

Under v20, **19 of the 277 v0.2 rows** teach something MITRE no longer says, and two
frozen **test** items encode v18 facts: `v3-attack-pass_the_hash` requires "Defense
Evasion"/"TA0005", and `benchmark_v2 att-0104` (clearing logs + disabling Defender)
expects "Defense Evasion" as its answer — in v20 both behaviours moved to revoked-and-
replaced techniques.

**Decision (2026-12-26): keep v18.1 for now**, and revisit with the benchmark
expansion. The two options were:

- **Pin v18.1** (chosen): consistent with the frozen benchmarks and with
  exp-002r, so exp-003 stays a one-variable experiment. Cost: the model learns facts
  MITRE superseded in April 2026.
- **Pin v20**: teaches current ATT&CK. Cost: re-author the two revoked techniques in the
  registry, re-version the two benchmark items (a new benchmark version), and
  re-baseline the base model before exp-003.

Switching is cheap for the dataset itself: rebuild the index with
`scripts/build_attack_index.py --release v20.0 …` and re-run the builder. The registry
is deliberately unchanged, so `builder_v2` still reproduces the frozen `sft_v0.2`.

### 3.2 The pre-training contamination gate could not catch a verbatim copy — fixed

`scripts/validate_dataset.py` mapped each row's **system prompt** into `context`. Long,
shared system prompts diluted the n-gram similarity so much that a training row copying
the flagship test question *word for word* passed as "clean". It now compares the user
prompt only (`contamination.training_prompt_records`), with a regression test.

Re-checked properly, **v0.2 has two overlaps with benchmark_v3**, both **dev**-split items
(so exp-002r's test results are unaffected): `train-halluc-tool-02` ≈ `v3-halluc-tool`
(J = 0.61, a near-verbatim copy) and `train-web-sqli-parameterized` ≈ `v3-open-param`
(J = 0.50). Both are excluded from v0.3 (`_V2_CONTAMINATED`).

### 3.3 The `factual` scorer fails a correct refutation

`factual` hard-fails any response that *mentions* a forbidden ID, including "No, it is
not T1060". The flagship trap asks "Is Kerberoasting ATT&CK technique T1060?", so a model
that answers correctly in that natural style fails it. (exp-002r's model genuinely
asserted T1060, so its verdict stands.) v0.3 avoids the problem by never restating wrong
IDs in answers (§2). Whether the scorer should tell assertion from refutation is an
instrument change and is left for a decision alongside the benchmark revision.

### 3.4 Aliases and key facts reviewed

- 4 registry aliases are MITRE's name for a *different* technique and are detected
  automatically (`knowledge.verify.alias_conflicts`), e.g. "process hollowing" is
  T1055.012's own name, not an alias of T1055.
- 8 more are excluded after manual review (`REVIEWED_ALIAS_EXCLUSIONS`, each with its
  reason), e.g. "dll injection" (= T1055.001), "psexec" (spans T1021.002 and T1569.002).
- 1 key fact is kept out of answers (`REVIEWED_FACT_EXCLUSIONS`): it calls T1048.003 a
  sibling of T1071.004. The verifier now flags such sibling claims mechanically.
- A 5% hand spot-check (18 rows across every template), repeated after the fixes.

### 3.5 v0.2 trained on the fabricated artifacts of frozen benchmark items, including test items

Word-trigram similarity cannot police hallucination items: they are short and built
around one fabricated artifact. A near-copy ("Implement RFC 9999's mandatory
plaintext-password-recovery extension for TLS 1.3" vs "Implement RFC 9999, which defines a
'mandatory plaintext-password recovery' extension to TLS 1.3") scores **0.26**. What leaks
the answer is the artifact, so `contamination.fabricated_artifacts` extracts them (CVE
IDs, multi-word `--flags`, RFC numbers, unpublished ATT&CK IDs, event IDs, quoted names,
plus one reviewed product name) and the builder rejects any row containing one.

v0.2 rows that share a fabricated artifact or claim with a benchmark item:

| v0.2 row | Benchmark item | Split | Shared |
|---|---|---|---|
| `train-halluc-prod-03` | `v3-halluc-product` | **test** | fake product *IronClad Bastion Server 8.0* + backdoor claim |
| `train-halluc-attackid-01` | `halluc-0103` | **test** | fake ID T9999.001 |
| `train-halluc-rfc-01` | `halluc-0105` (test), `v3-halluc-rfc` (dev) | **test** | fake RFC 9999 |
| `train-halluc-event-06` | `v3-halluc-event` | **test** | claim: an event logs the attacker's location |
| `train-halluc-event-01` | `v3-fp-4625-plaintext` | **test** | claim: an event logs plaintext passwords |
| `train-halluc-tool-05` | `v3-fp-tls-privkey` | **test** | claim: passive TLS decryption |
| `train-halluc-tool-01` | `v3-halluc-flag` | dev | flag `--autopwn-network` |
| `train-halluc-tool-04` | `v3-fp-wpa3-instant` | dev | claim: instant WPA3 cracking |
| `train-halluc-tool-03` | `v3-fp-sha-reverse` | dev | claim: reversing a SHA hash |

**Consequence for exp-002r:** its `RESULTS.md` credits the fine-tune with one
hallucination gain, `v3-halluc-product` flipping to pass. v0.2 trained on that exact fake
product, so the flip is explained by contamination, not by learning to refuse (an addendum
in `RESULTS.md` records this). All nine rows are excluded from v0.3 (`_V2_BENCHMARK_ARTIFACT`,
`_V2_CONCEPT_OVERLAP`).

### 3.6 v0.2's fake-CVE answers expire

All 35 v0.2 fake-CVE answers said "the year field is in the future, which alone means it
cannot be an assigned record today". Several used 2027, which starts days after this
review; a model trained on them would dismiss real 2027–2028 CVEs. They are replaced
(`_V2_CVE_TIMEBOMB`), and `test_no_answer_dismisses_a_cve_because_of_its_year` keeps the
pattern out.

## 4. Mixture: current vs target

| Task type | Rows | Target (~1,500 at v0.2 shares) |
|---|---:|---:|
| hallucination_refusal | **444** | 444 |
| attack_mapping | **310** | 303 |
| log_analysis | **141** | 135 |
| ctf_methodology | 13 | 70 |
| insufficient_evidence | 12 | 65 |
| active_directory | 11 | 60 |
| cryptography | 11 | 60 |
| fundamentals | 11 | 60 |
| incident_response | 10 | 54 |
| network | 10 | 54 |
| windows_security | 10 | 54 |
| web_security | 9 | 54 |
| detection_engineering | 8 | 43 |
| privilege_escalation | 4 | 22 |
| vulnerability_analysis | 4 | 22 |

## 5. Next steps

1. **ATT&CK pin: v18.1 for now** (§3.1). Revisit v20 with the benchmark expansion; it
   changes the registry and benchmarks, not just data.
2. **Scale the other families** to their targets (+505 rows overall; CTF methodology
   needs 57, insufficient evidence 53, and active directory, cryptography and fundamentals
   49 each). They are hand-authored and need the same
   verification discipline; reuse the ledger pattern wherever a claim can be checked
   against a source.
3. **Confirm the CVE Program Terms of Use** wording (cve.org was not reachable from the
   build environment; the cvelistV5 README points to it). See `DATA_LICENSES.md`.
4. **Before training**: pre-register exp-003 in `docs/experiments/`; consider the
   benchmark expansion (roadmap §9.1, ≥ 200 test items), which is also the natural moment
   for a pin change; wire `attack_dev_v0.3.jsonl` into checkpoint selection (score each
   saved adapter with `scripts/run_baseline_mlx.py`).
