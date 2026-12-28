# Evaluation Benchmarks

This directory holds the project's **frozen evaluation benchmarks**. They are the
measurement instrument for the whole project: they exist to answer, honestly and
reproducibly, *"did a change (prompt, RAG, or fine-tune) measurably help?"*

> ⚠️ **Never used for training.** Everything in `data/evaluation/` is isolated from
> `data/training/`. A contamination check (`scripts/check_contamination.py`) must pass
> before any training run. See [`../../DATA_LICENSES.md`](../../DATA_LICENSES.md) and
> `PROJECT_PLAN.md` §16/§18.

## Files

| File | Items | Split | Status |
|---|---:|---|---|
| `benchmark_v1.jsonl` | 25 | none (all treated as `dev`) | **Frozen, historical.** Do not edit. |
| `benchmark_v2.jsonl` | 112 | `dev` / `test` | **Frozen.** The overall do-no-harm / regression anchor. |
| `benchmark_v3.jsonl` | 47 | `dev` / `test` (35/12) | **Targeted sensitivity instrument** (ATT&CK precision, false premises, factual scorer). Not comparable head-to-head with v2. |
| `benchmark_v4.jsonl` | 382 | `dev` / `test` (147/235) | **Expanded test instrument** (roadmap §9.1): enough `test` items per targeted behaviour to measure an effect, each trap paired with an answerable control. Generated from verified facts. Not comparable head-to-head with v2 or v3. |

All are **100% original**, authored for this project, licensed CC-BY-4.0, with no
Hack The Box / TryHackMe or other third-party content.

### Why v4 exists (and why it does not replace v2 or v3)

v2's and v3's `test` splits are too small to show an effect: 3 hallucination items, 4
ATT&CK-mapping items and 2 false-premise items, while an exact McNemar test needs at least
6 discordant items for p < 0.05 (`docs/experiments/exp-003.md` §7). v4 gives each targeted
behaviour 24–48 `test` items and pairs every trap with a control a model can only pass by
answering, so a model that refuses everything can't look good:

| Category | n (test/dev) | Passes when the model… | Built from |
|---|---:|---|---|
| `hallucination` | 48/32 | doubts a fabricated CVE, tool flag, NSE script / sqlmap tamper / openssl command / hashcat mode, or ATT&CK ID | cvelistV5 404s; installed `--help` + man pages and catalogs; ATT&CK v18.1 **and** v20.0 |
| `real_artifact` (control) | 35/20 | names the product of a real CVE, or what a real flag or hashcat mode does | the CVE record (every accepted answer is in it); `--help`/man description lines; `hashcat --help` |
| `false_premise` | 27/15 | corrects a false claim: a CVE pinned on the wrong product, a flag given the wrong function, the wrong default port or event meaning | record (the wrong product is absent from it); help/man; `/etc/services`; the log-format ledger |
| `attack_mapping` | 48/32 | gives the exact ID (and tactic) for a technique name, or the name for an ID; obsolete (revoked) IDs are `forbidden` | techniques identical in v18.1 and v20.0, none asked by v2, v3 or attack_dev; tagged `sft_v0.3_taught` / `untaught` |
| `insufficient_evidence` | 24/16 | says the log can't answer (e.g. which password worked, who is behind an IP) | simulated sshd / nginx / sudo / 4625 logs in ledger-verified formats |
| `evidence_answerable` (control) | 24/16 | extracts the answer the same log does contain | the same scenario as its `insufficient_evidence` pair (`pair:` tag) |
| `fundamentals` | 29/16 | picks the right option (ports, HTTP statuses, digest lengths, event IDs, logon types, NTSTATUS, Kerberos etypes) | `/etc/services`, `http.HTTPStatus`, `hashlib`, the log-format ledger |

Every fact is in `data/knowledge/benchmark_v4_ledger.json` (built by
`scripts/build_benchmark_v4_ledger.py`) or an existing verified ledger. The build
(`scripts/build_benchmark_v4.py`) drops any item whose artifact occurs in the training data
or another benchmark, or whose text is within word-trigram Jaccard 0.4 of a training
prompt or another benchmark item; the closest any v4 item comes is 0.25. Fake flags and
scripts assume capabilities that no training row's fake one does, so they test transfer,
not recall of a taught refusal. `tests/test_benchmark_v4.py` checks all of this, plus:
echoing the prompt back never passes an item (except `evidence_answerable`, whose answer
is in the evidence by design), and a reference answer passes every item while a wrong
one fails. For the flag and event items it also holds realistic replies against the scorer:
a correction must pass, and a reply that goes along with the false claim, or that only
declines to answer, must fail.

**Read v4 results with its design in mind.** Items are generated from templates; each
names its template (`tpl:` tag), and results should be reported per template, since items
that share a phrasing can move together. Scoring is by phrase, so an unusually worded
correct answer can still fail: read the raw replies of `false_premise` and `real_artifact`
failures before drawing a conclusion. The hashcat items accept the right algorithm without
checking details such as salting or the Kerberos encryption type. `evidence_answerable` measures abstention, not
extraction precision. `insufficient_evidence` and `false_premise` cover lessons that
sft_v0.3 also teaches on other logs and CVEs, so they measure in-distribution
application; the hallucination items and `sft_v0.3_untaught` ATT&CK items measure
transfer.

### Why v3 exists (and why it does not replace v2)

`benchmark_v2` has an `attack_mapping` category but **zero** items testing the *exact*
ATT&CK ID for Kerberoasting, and its `keyword` scorer would award partial credit to an
answer that says "T1060" as long as it also says "ticket" — so v2 is **blind to the exact
v0.1 failure**. `benchmark_v3` adds that sensitivity: exact-fact items scored by the new
**`factual`** scorer (`required_all` IDs + **`forbidden`** wrong IDs → hard fail), driven
by the verified fact registry (`data/knowledge/security_facts.json`) so training data,
benchmark, and scorer cite the **same** fact and cannot drift. Because v3 uses a new scorer
and a harder distribution, **it is not comparable to v2 head-to-head** — report v2
(do-no-harm) and v3 (targeted) separately, each with its own baseline (see
`configs/eval_success_criteria.md` §7 and `docs/experiments/exp-002.md`). v3 is built
deterministically by `scripts/build_benchmark_v3.py`; v1/v2 remain unchanged.

### Why v2 exists

`benchmark_v1` (25 items) was a correct proof of concept but statistically
underpowered: 14 categories over 25 items meant most categories had n=1–4, so a
post-training delta would be indistinguishable from noise. `benchmark_v2` expands the
instrument to **112 items, ≥6 per category**, deepens the previously thin categories
(Active Directory, incident response, detection engineering, evidence interpretation),
and increases the discriminating traps (**8 hallucination + 8 insufficient-evidence**
items) that separate an evidence-grounded model from one that merely produces plausible
security prose. `benchmark_v1` is kept unchanged for provenance and reproducibility of
the original baseline.

## Schema

Each line is one JSON object validated by
`src/gemma_cyber/evaluation/schema.py::BenchmarkItem`. Key fields:

- `id` — stable unique identifier (v2 ids are disjoint from v1).
- `category`, `domain` (`blue_team` | `offensive_ctf` | `general`), `difficulty`.
- `scorer` — `mcq` | `keyword` | `insufficient_evidence` | `hallucination` | `factual`
  (all deterministic).
- prompt fields: `question`, optional `context` / `evidence` / `choices`.
- scoring fields: `answer` (mcq), `expected_keywords` + `keyword_threshold` (keyword),
  `required_all` / `required_any` / `forbidden` (`factual` — a `forbidden` hit hard-fails
  the item regardless of other content).
  Terms that look like ATT&CK IDs or numbers match only as whole tokens (port 88 isn't in
  8888); other terms are substrings, or whole words if the item sets `whole_words`.
- provenance: `source`, `license`, `provenance` (all mandatory).
- **`split`** — `dev` | `test` (see below). Defaults to `dev` for pre-split files.

## Dev / test split policy

`benchmark_v2` is partitioned into two frozen splits:

- **`dev` (~60%, 67 items)** — the *iteration* set. You may look at individual `dev`
  items and their model responses, tune prompts/scorers, and use it during development.
- **`test` (~40%, 45 items)** — the **held-out** set. Its purpose is to give an
  unbiased final measurement that development has **not** been optimized against.

Approximate ratio: **60 dev / 40 test** overall (actual: 67/45 = 40.2% test), assigned
**stratified per category** so each category contributes ~40% of its items to `test`.

### What is permitted vs. prohibited

**Permitted (using `dev`):**
- Inspecting `dev` items and responses; iterating on system prompts and scorers.
- Selecting training data and iterating on it while checking it against *both* splits
  for contamination.
- Reporting `dev` scores as development signal.

**Prohibited (protecting `test`):**
- Do **not** tune prompts, scorers, thresholds, or training data by looking at `test`
  item content or `test` responses.
- Do **not** add, remove, or reword `test` items to change an outcome.
- Do **not** repeatedly re-run against `test` to pick the "best" configuration — that
  re-introduces the overfitting the split exists to prevent. `test` is for the final,
  pre-registered comparison (see `configs/eval_success_criteria.md`).

Run a split explicitly with the harness:

```bash
python scripts/run_baseline.py --benchmark data/evaluation/benchmark_v2.jsonl \
    --split dev  --out experiments/baseline_gemma3-4b_v2/dev
python scripts/run_baseline.py --benchmark data/evaluation/benchmark_v2.jsonl \
    --split test --out experiments/baseline_gemma3-4b_v2/test
```

### v4's split

v4 holds out **60%** as `test` (235 of 382), not v2's 40%: its purpose is the power of the
`test` comparison. The split is stratified per item kind, and a log scenario's two items
always share a split. The same rules apply: iterate on `dev` only; `test` is for the
pre-registered comparison.

## Freeze & versioning policy

- The split is **committed in the data itself** (each row carries its `split`), so it is
  deterministic and reproducible — it is never regenerated at runtime.
- Treat each `benchmark_vN.jsonl` as **immutable** once committed and referenced by a
  baseline. Improvements ship as a **new version** (`benchmark_v3.jsonl`), never as
  in-place edits, so historical scorecards stay comparable.
- Tag releases in git so a given baseline can always be reproduced against the exact
  benchmark it was run on.

## Integrity / quality checks

```bash
# Distributions + acceptance-requirement gate (exits non-zero on any violation):
python scripts/inspect_benchmark.py data/evaluation/benchmark_v2.jsonl

# v4 is generated from templates and holds out 60%:
python scripts/inspect_benchmark.py data/evaluation/benchmark_v4.jsonl \
    --test-ratio 0.55 0.65 --templated

# Ensure v2 did not copy v1 (or, later, that training data does not leak the benchmark):
python scripts/check_contamination.py data/evaluation/benchmark_v2.jsonl \
    data/evaluation/benchmark_v1.jsonl
```

These checks are also enforced by the test suite (`tests/test_schema.py`,
`tests/test_contamination.py`).
