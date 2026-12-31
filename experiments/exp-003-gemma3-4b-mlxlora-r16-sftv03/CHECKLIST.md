# exp-003 owner checklist (Apple Silicon)

Pre-registration: [`docs/experiments/exp-003.md`](../../docs/experiments/exp-003.md).
**Do not change §5–§6.** This directory is `experiments/exp-003-gemma3-4b-mlxlora-r16-sftv03/`
as named in the registration.

One command after the setup checks below:

```bash
python scripts/run_exp_003.py
# equivalent: make exp-003
```

That runs the §3 gates, trains the treatment on `sft_v0.3`, selects one checkpoint
on `attack_dev_v0.3.jsonl` only, then evaluates **control** (MLX base), **treatment**
(selected v0.3 fused checkpoint), and **reference** (exp-002r `fused_ep3_4bit`) on
benchmarks v2, v3, and v4 (`test` and `dev`). v4 is secondary and cannot replace §6.

Linux CI / this prepare PR cannot run `mlx-lm`. It already ran gates, hash pins,
config checks, MLX split regeneration, `validate_dataset.py`, and pytest. Remaining
Mac-only work is listed at the bottom.

## Before you start

- [ ] Apple Silicon machine with enough unified memory (exp-002r used an M3 Max, 128 GB). Record the actual host in `RESULTS.md`.
- [ ] Python 3.11 or 3.12, repo at the commit you intend to train (this branch / its merge).
- [ ] Dev env + MLX stack:

  ```bash
  uv venv --python 3.12 .venv
  source .venv/bin/activate
  uv pip install -e ".[dev]"
  python -m pip install -r configs/training/requirements-train-mlx.txt
  ```

- [ ] Hugging Face access for `mlx-community/gemma-3-4b-it-4bit` (Gemma terms). `huggingface-cli login` if the weights are not already cached from exp-002r.
- [ ] **Reference arm weights** (gitignored): `experiments/exp-002r-gemma3-cyber-v0.2/fused_ep3_4bit/` from the exp-002r run. sha256 of `model.safetensors` must be `1ea70da8…f702` (`SHA256SUMS.txt`). The runner hashes this file before a real `--stage train`, `--stage eval`, or `all` run and exits if it is missing or the digest differs. `--dry-run` only warns.
- [ ] Disk: adapters + three fused epoch checkpoints + 18 eval directories. Do not delete them (`exp-003.md` §9).
- [ ] Confirm the dataset pin (the runner also checks this and **will not rewrite** the file):

  ```bash
  sha256sum data/training/sft_v0.3.jsonl
  # must equal d8676ce17f8cb2cdc065268cc7de3ffed5135637b606a22bff91ac8e38486a27
  # (latest §10 pin). If it differs, stop and record hash + changed row IDs in §10.
  # Optional: python scripts/run_exp_003.py --stage gates --diff-against PATH
  ```

- [ ] Optional preview (no `mlx-lm` train/eval): `python scripts/run_exp_003.py --dry-run`

## Run

```bash
python scripts/run_exp_003.py
```

`--force` is required if adapters, `selection.json`, or eval `results.json` already exist. The runner refuses to overwrite them otherwise (exit 4).

Stages if you need to resume:

| Command | What |
|---|---|
| `python scripts/run_exp_003.py --stage gates` | hashes, validate+contamination, artifacts, MLX split, pytest |
| `python scripts/run_exp_003.py --stage train` | cheap gates (hashes+config) + reference hash, then `train_mlx_lora.py` / v0.3 config / 3 epochs / `--skip-fuse` |
| `python scripts/run_exp_003.py --stage select` | cheap gates, fuse each epoch, score `attack_dev`, write `selection.json` |
| `python scripts/run_exp_003.py --stage eval` | cheap gates + reference hash, then control / treatment / reference × v2,v3,v4 × test,dev |

`--skip-pytest` skips the full suite after you have already had a green `pytest` on this commit. The registered gate still includes the suite; default is to run it. Single stages still run the cheap hash+config gates (not pytest). Training uses `--skip-fuse` because select fuses each epoch into `ckpt-*/fused`.

## After the run

- [ ] `selection.json` names the chosen epoch (highest attack_dev pass rate; tie → earlier epoch). That checkpoint is the only one scored on **test**.
- [ ] Write `RESULTS.md` against §6 **without moving the bar**. Include paired bootstrap 95% CIs and exact McNemar p as §7 requires. v4 is secondary (§10).
- [ ] Write `SHA256SUMS.txt` for adapters, fused checkpoints, and `results.json` **before** deleting anything.
- [ ] Keep adapters, fused models, and every results directory. Do **not** commit `*.safetensors`, fused model dirs, or secrets (see `.gitignore`, including `ckpt-*/fused/` and `ckpt-*/adapter/`). Scorecards, `selection.json`, `gates.Darwin.json` (Mac) / `gates.Linux.json` (CI), `RESULTS.md`, and `SHA256SUMS.txt` are the usual tracked artifacts.
- [ ] Tag `gemma3-cyber:v0.3` only if §6 passes; otherwise record the negative result and stop this lineage.

## What still needs this Mac

Verified on Linux in the prepare PR (not a substitute for the Mac run):

- Dataset / v4 / ledger sha256 vs the latest §10 pins (match; no row-ID changes).
- MLX train/valid split hashes and 1,348 / 180 counts (match).
- `configs/training/mlx_lora_gemma3_4b_v0.3.yaml` parses and matches the registered recipe.
- `validate_dataset.py` on the exact `sft_v0.3.jsonl` vs benchmarks v1–v4.
- `benchmark_artifact_problems`, `ready_for_training: true`, builder determinism / pytest.
- `scripts/train_mlx_lora.py --dry-run` (data + materialised config; no mlx).
- `--help` for the runner, trainer, and MLX eval script.
- Cheap gates, overwrite refusal, reference-hash mismatch, and mocked checkpoint selection (unit tests).

**Not run here (needs Apple Silicon + mlx-lm + the cached 4-bit Gemma weights + exp-002r fused_ep3_4bit):**

- `mlx_lm lora` training (1,011 iters).
- Fusing epoch adapters (`0000337`, `0000674`, `0001011`).
- `run_baseline_mlx.py` on attack_dev (checkpoint selection) and on the three arms × v2/v3/v4 × test/dev.
- Recording truncated-row counts from `mlx-lm` (§9).
- The §6 pass/fail verdict.
