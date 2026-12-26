# Data Licenses and Provenance

Every dataset artifact in this repo must have a known license and recorded provenance
(PROJECT_PLAN.md §16). Rows without a license are rejected by the schema validator.

## Tracked datasets

| Path | Contents | Source | License | Notes |
|---|---|---|---|---|
| `data/evaluation/benchmark_v1.jsonl` | Frozen evaluation benchmark (25 items) | **Original**, authored for this project | CC-BY-4.0 | No third-party content. Never used for training (contamination control). Historical; kept unchanged. |
| `data/evaluation/benchmark_v2.jsonl` | Frozen evaluation benchmark (112 items, dev/test split) | **Original**, authored for this project | CC-BY-4.0 | No third-party content (no HTB/THM). Never used for training. Ids disjoint from v1; verified contamination-clean vs v1. See `data/evaluation/README.md`. |
| `data/knowledge/attack_enterprise_index.json` | Offline index of MITRE ATT&CK Enterprise **v18.1**: technique/tactic IDs, names, tactic membership, parent and revoked-by links (no description text) | **MITRE ATT&CK**, derived from the official STIX bundle (`github.com/mitre/cti`, tag `ATT&CK-v18.1`) by `scripts/build_attack_index.py` | **ATT&CK license** (MITRE: non-exclusive, royalty-free, for research, development and commercial use) | © The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation. The file carries MITRE's copyright designation and the full ATT&CK license text, as the license requires of any copy. |
| `data/knowledge/hallucination_ledger.json` | Verification ledger for the sft_v0.3 hallucination family: CVE IDs, record state, publication dates, vendor/product names and CWE labels (no description text); 404 checks for unknown IDs; per-tool yes/no checks with package versions, help/man-page hashes and one short help line per real option | **CVE Program** records via `github.com/CVEProject/cvelistV5` (built by `scripts/build_hallucination_ledger.py`); Ubuntu 24.04 tool packages (`--help` output and man pages) | CVE content per the **CVE Program Terms of Use** (cve.org/Legal/TermsOfUse), as the cvelistV5 README states. ⚠️ The exact Terms wording could not be retrieved from the build environment — confirm before distribution. Help lines remain under each tool's own license | Facts only. CVE® is a registered trademark of The MITRE Corporation. |
| `data/knowledge/log_format_ledger.json` | Verified log formats and field meanings for the sft_v0.3 log-analysis family: printf/format strings, constant values (NTSTATUS, logon types, Kerberos etypes), Windows event titles, field names and one-line field descriptions, default User-Agent strings, source URLs and hashes | **OpenSSH** (`auth.c`, `sshkey.h`, `ssh-ed25519.c`, `sshd_config.5`), **nginx** (`ngx_http_log_module.c`, `ngx_times.c`), **sudo** (`eventlog.c`, `logging.c`), **Wine** (`ntstatus.h`, `ntsecapi.h`), **MIT krb5** (`krb5.hin`), **OSSEM-DD** (event YAML files), **THC Hydra** v9.5 (`hydra-http-form.c`); sqlmap's installed `settings.py`; built by `scripts/build_log_ledger.py` | Facts and short strings only, no code. Field descriptions are copied from OSSEM-DD: **MIT License**, © 2022 Open Threat Research Forge — keep this notice with any copy. The other projects' licenses (OpenSSH BSD-style, nginx BSD-2-Clause, sudo ISC, Wine LGPL-2.1, MIT krb5 MIT-style, Hydra AGPL-3.0, sqlmap GPL-2.0) cover their code, of which nothing is copied | Log lines in `sft_v0.3.jsonl` are rendered from these formats; all names, addresses (RFC 5737 documentation ranges and private 10/8) and SIDs in them are invented. |
| `data/training/sft_v0.3.jsonl` | exp-003 SFT data, **work in progress** (see `docs/training/sft_v0.3.md`) | **Original** prose + ATT&CK facts (IDs, names, tactic membership) from the index above | CC-BY-4.0 for the original text; the ATT&CK facts remain under the ATT&CK license | Reuses v0.2 rows (v0.2 provenance kept). Hallucination rows cite CVE facts from the ledger above; log-analysis rows are simulated logs rendered from the log-format ledger. Contamination-clean vs benchmark v1/v2/v3: the fixed, user-prompt-only text check **and** the artifact-level check. |
| `data/evaluation/attack_dev_v0.3.jsonl` | Held-out ATT&CK dev set (44 items, `factual` scorer) for checkpoint selection | **Original** questions + ATT&CK facts from the index above | CC-BY-4.0 / ATT&CK license, as above | Dev split only; phrasing never used in training; contamination-clean vs benchmark v2/v3 and vs `sft_v0.3`. |

## Policy

- ❌ **No scraping** of Hack The Box / TryHackMe walkthroughs, solutions, flags, questions, or paid material. This content is copyrighted and governed by their Terms of Service; using it as data is very likely prohibited and would also contaminate benchmarks. (See PROJECT_PLAN.md §16.)
- ✅ Prefer **original authored** examples and appropriately-licensed public data (e.g., MITRE ATT&CK, Sigma/YARA repos, NVD/CVE data) — each recorded here with its license before use.
- 🔒 **Evaluation vs. training separation:** `data/evaluation/` is frozen and never enters `data/training/`. A contamination check (`scripts/check_contamination.py`, backed by `src/gemma_cyber/data/contamination.py` — normalized exact + fuzzy n-gram Jaccard) must run and pass before any training run (Phase 3+).
- 🧾 Anything of uncertain legal status goes to `data/quarantine/` (git-ignored) and never into `data/training/`.

## Model license

Any model fine-tuned from Gemma remains **"a Gemma"** under the
[Gemma Terms of Use](https://ai.google.dev/gemma/terms) and its Prohibited Use Policy,
regardless of the training data. Distribution requires passing those terms downstream.
