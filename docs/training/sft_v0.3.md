# sft_v0.3 — training data for exp-003

> **Status: work in progress, not train-ready.** 573 rows (348 new, 225 reused from
> v0.2) plus a 44-item held-out dev set. The ATT&CK family is at its target; every other
> family is below it. `data/training/sft_v0.3.report.json` says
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
pytest tests/test_builder_v3.py tests/test_attack_index.py
```

The build is deterministic; `tests/test_builder_v3.py` fails if the committed files
differ from what the builder produces. The builder refuses to write anything if
`lint_items` finds a problem.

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

## 4. Mixture: current vs target

| Task type | Rows | Target (~1,500 at v0.2 shares) |
|---|---:|---:|
| hallucination_refusal | 125 | 444 |
| attack_mapping | **310** | 303 |
| log_analysis | 25 | 135 |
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
2. **Scale the other families** to their targets (+862 rows overall). They are
   hand-authored and need the same verification discipline; fabricated-artifact items
   (fake CVEs, tools) need a source to prove the artifact really does not exist.
3. **Before training**: pre-register exp-003 in `docs/experiments/`; consider the
   benchmark expansion (roadmap §9.1, ≥ 200 test items), which is also the natural moment
   for a pin change; wire `attack_dev_v0.3.jsonl` into checkpoint selection (score each
   saved adapter with `scripts/run_baseline_mlx.py`).
