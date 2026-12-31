"""Pre-registered exp-003 run: gates, train, checkpoint select, three-arm eval.

Pins the hashes, config, and command plan from ``docs/experiments/exp-003.md``.
Does **not** change the pass/fail bar (§5–§6). Training and fused-model evaluation
need Apple Silicon (``mlx-lm``). Hash checks, dataset gates, config parsing, MLX
split generation, and ``--dry-run`` / ``--help`` do not.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, assert_never, get_args

import yaml
from pydantic import ValidationError

from gemma_cyber.data.builder_v3 import benchmark_artifact_problems
from gemma_cyber.data.schema import load_training_dataset
from gemma_cyber.knowledge.attack_index import load_attack_index
from gemma_cyber.training.mlx_data import build_mlx_dataset

Stage = Literal["gates", "train", "select", "eval", "all"]
Arm = Literal["base", "v0.2", "v0.3"]
Bench = Literal["v2", "v3", "v4"]
Split = Literal["test", "dev"]

DATASET_REL = "data/training/sft_v0.3.jsonl"
REPORT_REL = "data/training/sft_v0.3.report.json"
CONFIG_REL = "configs/training/mlx_lora_gemma3_4b_v0.3.yaml"
EXP_REL = "experiments/exp-003-gemma3-4b-mlxlora-r16-sftv03"
ATTACK_DEV_REL = "data/evaluation/attack_dev_v0.3.jsonl"
REFERENCE_REL = "experiments/exp-002r-gemma3-cyber-v0.2/fused_ep3_4bit"
REFERENCE_WEIGHTS_REL = f"{REFERENCE_REL}/model.safetensors"
REFERENCE_SHA256SUMS_REL = "experiments/exp-002r-gemma3-cyber-v0.2/SHA256SUMS.txt"
# Fallback if SHA256SUMS.txt is unreadable; the file is the source of truth.
REFERENCE_WEIGHTS_SHA256 = (
    "1ea70da8a68526b1abbffb1eff6738319f961550348ee90ecea0bedd497ef702"
)
OVERWRITE_RC = 4
BASE_MODEL = "mlx-community/gemma-3-4b-it-4bit"
EPOCHS = 3
CHECKPOINT_STEPS = (337, 674, 1011)
VAL_FRACTION = 0.12
REGISTERED_TOTAL = 1528
REGISTERED_TRAIN = 1348
REGISTERED_VALID = 180

# Latest pins from docs/experiments/exp-003.md §10 (2026-12-28, review of 7276a08
# for the dataset / MLX splits; benchmark_v4 from the previous §10 entry).
REGISTERED_SHA256 = {
    DATASET_REL: "d8676ce17f8cb2cdc065268cc7de3ffed5135637b606a22bff91ac8e38486a27",
    "data/evaluation/benchmark_v4.jsonl": (
        "6018f6b115f85d148b9c0fd31b782dd2eb1771aabfe53df5636061f476a353f6"
    ),
    "data/knowledge/benchmark_v4_ledger.json": (
        "a987ddcf1e7b06295bc23a156c32a7ffd07f76a33e90882d464c24c5aa6db928"
    ),
}
REGISTERED_MLX_SHA256 = {
    "train": "c9a352f237dc113979f45861ccb3f4328c8b042bfcadbe508ad2a4c2c781050f",
    "valid": "a28bf92e2f6de3e6c286e415615d2ecc38c3d9ff5e5b14056b810a64e5234994",
}

LORA_KEYS = (
    "self_attn.q_proj",
    "self_attn.k_proj",
    "self_attn.v_proj",
    "self_attn.o_proj",
    "mlp.gate_proj",
    "mlp.up_proj",
    "mlp.down_proj",
)

CONTAMINATION_BENCHMARKS = (
    "data/evaluation/benchmark_v1.jsonl",
    "data/evaluation/benchmark_v2.jsonl",
    "data/evaluation/benchmark_v3.jsonl",
    "data/evaluation/benchmark_v4.jsonl",  # secondary instrument; PR #7 also gated this
)

GATE_PATHS = (
    DATASET_REL,
    REPORT_REL,
    CONFIG_REL,
    ATTACK_DEV_REL,
    "scripts/train_mlx_lora.py",
    "scripts/run_baseline_mlx.py",
    "scripts/validate_dataset.py",
    *CONTAMINATION_BENCHMARKS,
    "data/knowledge/benchmark_v4_ledger.json",
)


@dataclass(frozen=True)
class HashCheck:
    relpath: str
    expected: str
    actual: str
    missing: bool = False

    @property
    def ok(self) -> bool:
        return not self.missing and self.actual == self.expected


def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compare_registered_hashes(repo: Path) -> list[HashCheck]:
    checks: list[HashCheck] = []
    for rel, expected in REGISTERED_SHA256.items():
        path = repo / rel
        if not path.is_file():
            checks.append(HashCheck(relpath=rel, expected=expected, actual="", missing=True))
            continue
        checks.append(
            HashCheck(relpath=rel, expected=expected, actual=sha256_file(path), missing=False)
        )
    return checks


def jsonl_id_diff(current: Path, baseline: Path) -> list[str]:
    """Row IDs added, removed, or whose JSON line changed. Does not rewrite files."""

    def by_id(path: Path) -> dict[str, str]:
        rows: dict[str, str] = {}
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno} invalid JSON: {exc}") from exc
            if "id" not in rec:
                raise ValueError(f"{path}:{lineno} missing 'id'")
            rows[str(rec["id"])] = line
        return rows

    a, b = by_id(current), by_id(baseline)
    changed = sorted(set(a) | set(b), key=str)
    return [i for i in changed if a.get(i) != b.get(i)]


def load_training_config(repo: Path, config_path: Path | None = None) -> dict[str, Any]:
    path = config_path or (repo / CONFIG_REL)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid YAML config: {path}")
    return data


def check_training_config(cfg: dict[str, Any]) -> list[str]:
    """Mismatches vs the pre-registered recipe. Empty means the config is unchanged."""
    expected: dict[str, Any] = {
        "model": BASE_MODEL,
        "train": True,
        "fine_tune_type": "lora",
        "optimizer": "adamw",
        "data": "data/training/mlx/sft_v0.3",
        "_source_dataset": DATASET_REL,
        "_val_fraction": VAL_FRACTION,
        "seed": 42,
        "num_layers": 16,
        "batch_size": 4,
        "iters": 1011,
        "max_seq_length": 1024,
        "learning_rate": 0.0002,
        "mask_prompt": True,
        "steps_per_eval": 337,
        "save_every": 337,
        "adapter_path": f"{EXP_REL}/mlx_adapters",
    }
    problems: list[str] = []
    for key, want in expected.items():
        got = cfg.get(key)
        if got != want:
            problems.append(f"{key}: expected {want!r}, got {got!r}")
    lora = cfg.get("lora_parameters")
    if not isinstance(lora, dict):
        problems.append("lora_parameters: missing")
        return problems
    if lora.get("rank") != 16:
        problems.append(f"lora rank: expected 16, got {lora.get('rank')!r}")
    if lora.get("scale") != 2.0:
        problems.append(f"lora scale: expected 2.0, got {lora.get('scale')!r}")
    if lora.get("dropout") != 0.05:
        problems.append(f"lora dropout: expected 0.05, got {lora.get('dropout')!r}")
    if tuple(lora.get("keys") or ()) != LORA_KEYS:
        problems.append(f"lora keys: expected {list(LORA_KEYS)}, got {lora.get('keys')!r}")
    sched = cfg.get("lr_schedule")
    if not isinstance(sched, dict):
        problems.append("lr_schedule: missing")
        return problems
    if sched.get("name") != "cosine_decay":
        problems.append(f"lr_schedule.name: expected 'cosine_decay', got {sched.get('name')!r}")
    if sched.get("warmup") != 10:
        problems.append(f"lr_schedule.warmup: expected 10, got {sched.get('warmup')!r}")
    if sched.get("warmup_init") != 1.0e-6:
        problems.append(
            f"lr_schedule.warmup_init: expected 1e-6, got {sched.get('warmup_init')!r}"
        )
    args = sched.get("arguments")
    if not isinstance(args, list) or len(args) < 2:
        problems.append(f"lr_schedule.arguments: expected [0.0002, 1011, ...], got {args!r}")
    elif args[0] != 0.0002 or args[1] != 1011:
        problems.append(f"lr_schedule.arguments: expected [0.0002, 1011, ...], got {args!r}")
    return problems


def missing_gate_paths(repo: Path) -> list[str]:
    return [rel for rel in GATE_PATHS if not (repo / rel).exists()]


def reference_fused_dir(repo: Path) -> Path:
    return repo / REFERENCE_REL


def padded_step(step: int) -> str:
    return f"{step:07d}"


def select_checkpoint(scores: list[tuple[int, float]]) -> int:
    """Highest attack_dev pass rate; on a tie, the earlier epoch (exp-003.md §5)."""
    if not scores:
        raise ValueError("no checkpoint scores")
    unknown = [s for s, _ in scores if s not in CHECKPOINT_STEPS]
    if unknown:
        raise ValueError(f"unexpected checkpoint steps: {unknown}")
    return min(scores, key=lambda item: (-item[1], item[0]))[0]


def train_command(repo: Path) -> list[str]:
    # --skip-fuse: run_select fuses each epoch into ckpt-*/fused. The trainer's
    # extra fused_model/ copy of the last epoch is redundant (disk + time).
    return [
        sys.executable,
        str(repo / "scripts/train_mlx_lora.py"),
        "-c",
        str(repo / CONFIG_REL),
        "--epochs",
        str(EPOCHS),
        "--skip-fuse",
    ]


def expected_reference_sha256(repo: Path) -> str:
    sums = repo / REFERENCE_SHA256SUMS_REL
    if sums.is_file():
        needle = REFERENCE_WEIGHTS_REL
        for line in sums.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1] == needle:
                return parts[0]
    return REFERENCE_WEIGHTS_SHA256


def check_reference_arm(repo: Path) -> list[str]:
    """Existence + sha256 of exp-002r fused_ep3_4bit (fail-fast before training)."""
    fused = reference_fused_dir(repo)
    weights = repo / REFERENCE_WEIGHTS_REL
    if not fused.exists():
        return [f"missing {REFERENCE_REL}"]
    if not weights.is_file():
        return [f"missing {REFERENCE_WEIGHTS_REL}"]
    actual = sha256_file(weights)
    expected = expected_reference_sha256(repo)
    if actual != expected:
        return [f"{REFERENCE_WEIGHTS_REL}: expected {expected}, got {actual}"]
    return []


def adapter_checkpoint_files(repo: Path) -> list[Path]:
    adapters = repo / EXP_REL / "mlx_adapters"
    if not adapters.is_dir():
        return []
    return sorted(adapters.glob("*_adapters.safetensors"))


def eval_results_files(repo: Path) -> list[Path]:
    return [
        eval_out_dir(repo, arm, bench, split) / "results.json"
        for arm in get_args(Arm)
        for bench in get_args(Bench)
        for split in get_args(Split)
    ]


def overwrite_targets(repo: Path, stage: Stage) -> list[Path]:
    targets: list[Path] = []
    if stage in ("train", "all"):
        targets.extend(adapter_checkpoint_files(repo))
    if stage in ("select", "all"):
        targets.append(repo / EXP_REL / "selection.json")
    if stage in ("eval", "all"):
        targets.extend(eval_results_files(repo))
    return [p for p in targets if p.exists()]


def refuse_or_log_overwrite(repo: Path, stage: Stage, *, force: bool) -> int:
    existing = overwrite_targets(repo, stage)
    if not existing:
        return 0
    if not force:
        print(
            "ERROR: refusing to overwrite existing artifacts (pass --force):",
            file=sys.stderr,
        )
        for path in existing:
            print(f"  {path}", file=sys.stderr)
        return OVERWRITE_RC
    for path in existing:
        print(f"WARNING: --force overwriting {path}", flush=True)
    return 0


def validate_dataset_command(repo: Path) -> list[str]:
    return [
        sys.executable,
        str(repo / "scripts/validate_dataset.py"),
        "--dataset",
        str(repo / DATASET_REL),
        "--check-contamination",
        *[str(repo / rel) for rel in CONTAMINATION_BENCHMARKS],
    ]


def fuse_command(repo: Path, adapter_path: Path, save_path: Path) -> list[str]:
    return [
        sys.executable,
        "-m",
        "mlx_lm",
        "fuse",
        "--model",
        BASE_MODEL,
        "--adapter-path",
        str(adapter_path),
        "--save-path",
        str(save_path),
    ]


def attack_dev_command(repo: Path, model: Path, out_dir: Path) -> list[str]:
    return [
        sys.executable,
        str(repo / "scripts/run_baseline_mlx.py"),
        "--model",
        str(model),
        "--benchmark",
        str(repo / ATTACK_DEV_REL),
        "--out",
        str(out_dir),
    ]


def arm_model(arm: Arm, *, selected_fused: Path | None, repo: Path) -> str:
    if arm == "base":
        return BASE_MODEL
    if arm == "v0.2":
        return str(repo / REFERENCE_REL)
    if arm == "v0.3":
        if selected_fused is None:
            raise ValueError("v0.3 arm needs the selected fused checkpoint")
        return str(selected_fused)
    assert_never(arm)


def eval_out_dir(repo: Path, arm: Arm, bench: Bench, split: Split) -> Path:
    return repo / EXP_REL / f"{arm}-{bench}-{split}"


def eval_command(
    repo: Path,
    arm: Arm,
    bench: Bench,
    split: Split,
    *,
    selected_fused: Path | None,
) -> list[str]:
    return [
        sys.executable,
        str(repo / "scripts/run_baseline_mlx.py"),
        "--model",
        arm_model(arm, selected_fused=selected_fused, repo=repo),
        "--benchmark",
        str(repo / f"data/evaluation/benchmark_{bench}.jsonl"),
        "--split",
        split,
        "--out",
        str(eval_out_dir(repo, arm, bench, split)),
    ]


def eval_commands(repo: Path, *, selected_fused: Path | None) -> list[list[str]]:
    cmds: list[list[str]] = []
    for arm in get_args(Arm):
        for bench in get_args(Bench):
            for split in get_args(Split):
                cmds.append(
                    eval_command(
                        repo, arm, bench, split, selected_fused=selected_fused,
                    )
                )
    return cmds


def format_cmd(cmd: list[str]) -> str:
    parts: list[str] = []
    for part in cmd:
        if any(ch.isspace() for ch in part):
            parts.append(f'"{part}"')
        else:
            parts.append(part)
    return " ".join(parts)


def command_plan(repo: Path, *, selected_step: int | None = None) -> list[str]:
    """The registered §8 sequence, as argv lists rendered for display."""
    lines = [
        "# 1. train (3 epochs, checkpoint per epoch; --skip-fuse, select fuses each)",
        format_cmd(train_command(repo)),
        "# 2. checkpoint selection on attack_dev (not a result)",
    ]
    for step in CHECKPOINT_STEPS:
        pad = padded_step(step)
        ckpt = repo / EXP_REL / f"ckpt-{pad}"
        lines.append(f"# epoch step {step}")
        lines.append(format_cmd(fuse_command(repo, ckpt / "adapter", ckpt / "fused")))
        lines.append(format_cmd(attack_dev_command(repo, ckpt / "fused", ckpt / "attack-dev")))
    sel = (
        repo / EXP_REL / f"ckpt-{padded_step(selected_step)}" / "fused"
        if selected_step is not None
        else repo / EXP_REL / "ckpt-<selected>" / "fused"
    )
    lines.append("# 3. evaluate control (base), reference (v0.2), treatment (v0.3)")
    for cmd in eval_commands(repo, selected_fused=sel):
        lines.append(format_cmd(cmd))
    return lines


def prepare_mlx_splits(repo: Path) -> dict[str, Any]:
    cfg = load_training_config(repo)
    source = repo / str(cfg["_source_dataset"])
    out_dir = repo / str(cfg["data"])
    val_fraction = float(cfg["_val_fraction"])
    return build_mlx_dataset(source, out_dir, val_fraction=val_fraction)


def mlx_split_checks(manifest: dict[str, Any]) -> list[HashCheck]:
    outputs = manifest["outputs"]
    return [
        HashCheck(
            relpath=f"MLX {name}.jsonl",
            expected=REGISTERED_MLX_SHA256[name],
            actual=str(outputs[name]["sha256"]),
        )
        for name in ("train", "valid")
    ]


def check_ready_for_training(repo: Path) -> list[str]:
    path = repo / REPORT_REL
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{REPORT_REL}: {exc}"]
    if not isinstance(report, dict):
        return [f"{REPORT_REL}: expected a JSON object"]
    problems: list[str] = []
    if report.get("ready_for_training") is not True:
        problems.append(f"ready_for_training={report.get('ready_for_training')!r}")
    if report.get("total") != REGISTERED_TOTAL:
        problems.append(f"total={report.get('total')!r}, expected {REGISTERED_TOTAL}")
    pinned = (report.get("sha256") or {}).get(DATASET_REL)
    if pinned != REGISTERED_SHA256[DATASET_REL]:
        problems.append(
            f"report sha256 {pinned!r} != registered {REGISTERED_SHA256[DATASET_REL]}"
        )
    return problems


def check_benchmark_artifacts(repo: Path) -> list[str]:
    try:
        items = load_training_dataset(repo / DATASET_REL)
        return benchmark_artifact_problems(items, load_attack_index())
    except (OSError, ValueError, TypeError, json.JSONDecodeError, ValidationError) as exc:
        return [str(exc)]


def report_reference_arm(repo: Path, *, dry_run: bool) -> int:
    """Fail-fast hash of exp-002r fused_ep3_4bit before a real train/eval."""
    problems = check_reference_arm(repo)
    if not problems:
        print(f"OK: reference arm {REFERENCE_REL} sha256 matches")
        return 0
    heading = (
        "NOTE: reference arm not verified (needed on the Mac before a real run):"
        if dry_run
        else "ERROR: reference arm (exp-002r fused_ep3_4bit) failed hash/existence check:"
    )
    stream = sys.stdout if dry_run else sys.stderr
    print(heading, file=stream)
    for problem in problems:
        print(f"  {problem}", file=stream)
    return 0 if dry_run else 2


def expected_iters(train_count: int, batch_size: int, epochs: int = EPOCHS) -> int:
    return math.ceil(train_count / batch_size) * epochs


def _run(cmd: list[str], *, cwd: Path) -> int:
    print("$", format_cmd(cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd).returncode


def run_cheap_gates(repo: Path) -> int:
    """Hash pins + config recipe only (no pytest, no contamination scan)."""
    print("Cheap gates: hash pins + training-config recipe (no pytest).", flush=True)
    failed = False
    hashes = compare_registered_hashes(repo)
    for check in hashes:
        if check.ok:
            print(f"OK: {check.relpath}")
            continue
        failed = True
        if check.missing:
            print(f"MISSING: {check.relpath}", file=sys.stderr)
        else:
            print(f"DEVIATION: {check.relpath}", file=sys.stderr)
            print(f"  registered {check.expected}", file=sys.stderr)
            print(f"  actual     {check.actual}", file=sys.stderr)
    try:
        cfg = load_training_config(repo)
        config_problems = check_training_config(cfg)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        config_problems = [str(exc)]
    if config_problems:
        failed = True
        print("FAIL: training config does not match the pre-registered recipe:", file=sys.stderr)
        for problem in config_problems:
            print(f"  {problem}", file=sys.stderr)
    else:
        print("OK: mlx_lora_gemma3_4b_v0.3.yaml matches the registered recipe")
    if failed:
        print("CHEAP GATES FAILED. Do not train or eval.", file=sys.stderr)
        return 1
    print("Cheap gates passed.")
    return 0


def run_gates(
    repo: Path,
    *,
    skip_pytest: bool = False,
    write_report: bool = True,
    diff_against: Path | None = None,
) -> int:
    exp = repo / EXP_REL
    exp.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "experiment": "exp-003",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "platform": platform.system(),
        "checks": {},
    }
    failed = False

    missing = missing_gate_paths(repo)
    report["checks"]["paths"] = {"ok": not missing, "missing": missing}
    if missing:
        print("FAIL: missing required paths:", file=sys.stderr)
        for rel in missing:
            print(f"  {rel}", file=sys.stderr)
        failed = True
    else:
        print("OK: required paths resolve")

    hashes = compare_registered_hashes(repo)
    report["checks"]["hashes"] = [asdict(h) | {"ok": h.ok} for h in hashes]
    for check in hashes:
        if check.ok:
            print(f"OK: {check.relpath}")
            print(f"  registered {check.expected}")
            print(f"  actual     {check.actual}")
            continue
        failed = True
        if check.missing:
            print(f"MISSING: {check.relpath} (expected sha256 {check.expected})", file=sys.stderr)
            continue
        print(f"DEVIATION: {check.relpath}")
        print(f"  registered {check.expected}")
        print(f"  actual     {check.actual}")
        print(
            "  Record the new hash and changed row IDs in docs/experiments/"
            "exp-003.md §10 before training. Do not silently rewrite the file.",
            file=sys.stderr,
        )
    if any(not h.ok for h in hashes):
        dataset = repo / DATASET_REL
        if diff_against is not None and dataset.is_file():
            try:
                changed = jsonl_id_diff(dataset, diff_against)
            except (OSError, ValueError) as exc:
                print(f"ERROR: --diff-against failed: {exc}", file=sys.stderr)
            else:
                print(f"Changed row IDs ({len(changed)}): {', '.join(changed) or '(none)'}")
        else:
            print(
                "Pass --diff-against PATH to list changed training-row IDs. "
                "Files are left as-is.",
                file=sys.stderr,
            )

    try:
        cfg = load_training_config(repo)
        config_problems = check_training_config(cfg)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        config_problems = [str(exc)]
    report["checks"]["config"] = {"ok": not config_problems, "problems": config_problems}
    if config_problems:
        print("FAIL: training config does not match the pre-registered recipe:", file=sys.stderr)
        for problem in config_problems:
            print(f"  {problem}", file=sys.stderr)
        failed = True
    else:
        print("OK: mlx_lora_gemma3_4b_v0.3.yaml matches the registered recipe")

    ready_problems = check_ready_for_training(repo) if (repo / REPORT_REL).is_file() else [
        f"missing {REPORT_REL}",
    ]
    report["checks"]["ready_for_training"] = {
        "ok": not ready_problems, "problems": ready_problems,
    }
    if ready_problems:
        print("FAIL: ready_for_training gate:", file=sys.stderr)
        for problem in ready_problems:
            print(f"  {problem}", file=sys.stderr)
        failed = True
    else:
        print("OK: ready_for_training=true (1,528 rows)")

    if (repo / DATASET_REL).is_file():
        artifact_problems = check_benchmark_artifacts(repo)
    else:
        artifact_problems = [f"missing {DATASET_REL}"]
    report["checks"]["benchmark_artifacts"] = {
        "ok": not artifact_problems, "problems": artifact_problems,
    }
    if artifact_problems:
        print("FAIL: benchmark_artifact_problems:", file=sys.stderr)
        for problem in artifact_problems:
            print(f"  {problem}", file=sys.stderr)
        failed = True
    else:
        print("OK: benchmark_artifact_problems=[]")

    if (repo / DATASET_REL).is_file() and not config_problems:
        try:
            manifest = prepare_mlx_splits(repo)
        except (OSError, ValueError) as exc:
            report["checks"]["mlx_split"] = {"ok": False, "problems": [str(exc)]}
            print(f"FAIL: MLX split prep: {exc}", file=sys.stderr)
            failed = True
        else:
            split_checks = mlx_split_checks(manifest)
            counts = manifest["counts"]
            count_ok = (
                counts.get("train") == REGISTERED_TRAIN
                and counts.get("valid") == REGISTERED_VALID
                and counts.get("total") == REGISTERED_TOTAL
            )
            iters = expected_iters(int(counts["train"]), int(cfg["batch_size"]))
            report["checks"]["mlx_split"] = {
                "ok": all(c.ok for c in split_checks) and count_ok and iters == 1011,
                "counts": counts,
                "iters": iters,
                "hashes": [asdict(h) | {"ok": h.ok} for h in split_checks],
            }
            for check in split_checks:
                status = "OK" if check.ok else "DEVIATION"
                print(f"{status}: {check.relpath}")
                print(f"  registered {check.expected}")
                print(f"  actual     {check.actual}")
                if not check.ok:
                    failed = True
            if not count_ok:
                print(f"FAIL: MLX split counts {counts}", file=sys.stderr)
                failed = True
            elif iters != 1011:
                print(f"FAIL: derived iters {iters}, registered 1011", file=sys.stderr)
                failed = True
            else:
                print(
                    f"OK: MLX split {counts['train']} train / {counts['valid']} valid; "
                    "iters=1011"
                )
    else:
        report["checks"]["mlx_split"] = {"ok": False, "skipped": True}

    if not missing:
        rc = _run(validate_dataset_command(repo), cwd=repo)
        report["checks"]["validate_dataset"] = {"ok": rc == 0, "returncode": rc}
        if rc != 0:
            print("FAIL: validate_dataset.py (schema / contamination)", file=sys.stderr)
            failed = True
        else:
            print("OK: validate_dataset.py (schema + contamination vs v1–v4)")
    else:
        report["checks"]["validate_dataset"] = {"ok": False, "skipped": True}

    if skip_pytest:
        report["checks"]["pytest"] = {"ok": True, "skipped": True}
        print("SKIP: pytest (--skip-pytest)")
    else:
        rc = _run([sys.executable, "-m", "pytest"], cwd=repo)
        report["checks"]["pytest"] = {"ok": rc == 0, "returncode": rc}
        if rc != 0:
            print("FAIL: pytest", file=sys.stderr)
            failed = True
        else:
            print("OK: pytest")

    report["ok"] = not failed
    if write_report:
        out = exp / f"gates.{platform.system()}.json"
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out}")
    if failed:
        print("\nGATES FAILED. Do not train.", file=sys.stderr)
        return 1
    print("\nGATES PASSED. Dataset matches the latest §10 pins; §5–§6 unchanged.")
    return 0


def stage_checkpoint_adapter(repo: Path, step: int) -> Path:
    pad = padded_step(step)
    src_dir = repo / EXP_REL / "mlx_adapters"
    src = src_dir / f"{pad}_adapters.safetensors"
    if not src.is_file():
        raise FileNotFoundError(
            f"missing adapter checkpoint {src} (train on Apple Silicon first)"
        )
    dest_dir = repo / EXP_REL / f"ckpt-{pad}" / "adapter"
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest_dir / "adapters.safetensors")
    config = src_dir / "adapter_config.json"
    if not config.is_file():
        raise FileNotFoundError(f"missing {config}")
    shutil.copy2(config, dest_dir / "adapter_config.json")
    return dest_dir


def read_pass_rate(results_json: Path) -> float:
    data = json.loads(results_json.read_text(encoding="utf-8"))
    return float(data["overall"]["pass_rate"])


def run_train(repo: Path, *, dry_run: bool) -> int:
    cmd = train_command(repo)
    if dry_run:
        print("[dry-run]", format_cmd(cmd), flush=True)
        return 0
    return _run(cmd, cwd=repo)


def run_select(repo: Path, *, dry_run: bool) -> int:
    scores: list[tuple[int, float]] = []
    for step in CHECKPOINT_STEPS:
        pad = padded_step(step)
        ckpt = repo / EXP_REL / f"ckpt-{pad}"
        fused = ckpt / "fused"
        attack_out = ckpt / "attack-dev"
        if dry_run:
            print(f"[dry-run] stage adapter {pad}, fuse, score attack_dev", flush=True)
            print(" ", format_cmd(fuse_command(repo, ckpt / "adapter", fused)), flush=True)
            print(" ", format_cmd(attack_dev_command(repo, fused, attack_out)), flush=True)
            continue
        try:
            adapter = stage_checkpoint_adapter(repo, step)
        except FileNotFoundError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        rc = _run(fuse_command(repo, adapter, fused), cwd=repo)
        if rc != 0:
            return rc
        rc = _run(attack_dev_command(repo, fused, attack_out), cwd=repo)
        if rc != 0:
            return rc
        try:
            rate = read_pass_rate(attack_out / "results.json")
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            print(f"ERROR: attack_dev results for step {step}: {exc}", file=sys.stderr)
            return 2
        scores.append((step, rate))
        print(f"attack_dev step {step}: pass_rate={rate}")
    if dry_run:
        print(
            "[dry-run] would select highest attack_dev pass_rate; tie -> earlier epoch",
            flush=True,
        )
        return 0
    selected = select_checkpoint(scores)
    payload = {
        "rule": "highest attack_dev pass_rate; tie -> earlier epoch",
        "scores": [{"step": s, "pass_rate": r} for s, r in scores],
        "selected_step": selected,
        "selected_fused": f"{EXP_REL}/ckpt-{padded_step(selected)}/fused",
    }
    out = repo / EXP_REL / "selection.json"
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"selected step {selected} -> {out}")
    return 0


def run_eval(repo: Path, *, dry_run: bool) -> int:
    if dry_run:
        placeholder = repo / EXP_REL / "ckpt-<selected>" / "fused"
        for cmd in eval_commands(repo, selected_fused=placeholder):
            print("[dry-run]", format_cmd(cmd))
        return 0
    selection_path = repo / EXP_REL / "selection.json"
    if not selection_path.is_file():
        print("ERROR: selection.json missing; run --stage select first", file=sys.stderr)
        return 2
    try:
        selection = json.loads(selection_path.read_text(encoding="utf-8"))
        selected_step = int(selection["selected_step"])
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: selection.json: {exc}", file=sys.stderr)
        return 2
    selected_fused = repo / EXP_REL / f"ckpt-{padded_step(selected_step)}" / "fused"
    if not selected_fused.exists():
        print(f"ERROR: selected fused model missing: {selected_fused}", file=sys.stderr)
        return 2
    for cmd in eval_commands(repo, selected_fused=selected_fused):
        rc = _run(cmd, cwd=repo)
        if rc != 0:
            return rc
    return 0


def run_stage(
    stage: Stage,
    repo: Path,
    *,
    dry_run: bool,
    skip_pytest: bool,
    force: bool = False,
    diff_against: Path | None = None,
) -> int:
    if stage == "gates":
        return run_gates(repo, skip_pytest=skip_pytest, diff_against=diff_against)
    if stage == "all":
        rc = run_gates(repo, skip_pytest=skip_pytest, diff_against=diff_against)
        if rc != 0:
            return rc
        print("\n--- command plan (exp-003.md §8) ---")
        for line in command_plan(repo):
            print(line)
        rc = report_reference_arm(repo, dry_run=dry_run)
        if rc != 0:
            return rc
        if not dry_run:
            rc = refuse_or_log_overwrite(repo, "all", force=force)
            if rc != 0:
                return rc
        if dry_run:
            print("\nDRY RUN: gates passed; not invoking mlx-lm train/fuse/eval.")
            print("Apple Silicon still needed for training and the three-arm evaluation.")
        rc = run_train(repo, dry_run=dry_run)
        if rc != 0:
            return rc
        rc = run_select(repo, dry_run=dry_run)
        if rc != 0:
            return rc
        return run_eval(repo, dry_run=dry_run)
    if stage == "train":
        rc = _prepare_single_stage(repo, "train", dry_run=dry_run, force=force)
        if rc != 0:
            return rc
        return run_train(repo, dry_run=dry_run)
    if stage == "select":
        rc = _prepare_single_stage(repo, "select", dry_run=dry_run, force=force)
        if rc != 0:
            return rc
        return run_select(repo, dry_run=dry_run)
    if stage == "eval":
        rc = _prepare_single_stage(repo, "eval", dry_run=dry_run, force=force)
        if rc != 0:
            return rc
        return run_eval(repo, dry_run=dry_run)
    assert_never(stage)


def _prepare_single_stage(
    repo: Path,
    stage: Literal["train", "select", "eval"],
    *,
    dry_run: bool,
    force: bool,
) -> int:
    rc = run_cheap_gates(repo)
    if rc != 0:
        return rc
    if stage in ("train", "eval"):
        rc = report_reference_arm(repo, dry_run=dry_run)
        if rc != 0:
            return rc
    if not dry_run:
        return refuse_or_log_overwrite(repo, stage, force=force)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--stage",
        choices=get_args(Stage),
        default="all",
        help="gates | train | select | eval | all (default: all)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="run gates (and data prep); print train/select/eval commands; no mlx-lm",
    )
    parser.add_argument(
        "--skip-pytest",
        action="store_true",
        help="skip the full pytest suite (still a registered gate; default is to run it)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite existing adapters, selection.json, or eval results.json",
    )
    parser.add_argument(
        "--diff-against",
        type=Path,
        default=None,
        help="if a registered hash differs, list changed training-row IDs vs this JSONL",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="repository root (default: autodetect)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo = (args.repo or repo_root()).resolve()
    stage: Stage = args.stage
    return run_stage(
        stage,
        repo,
        dry_run=args.dry_run,
        skip_pytest=args.skip_pytest,
        force=args.force,
        diff_against=args.diff_against,
    )


if __name__ == "__main__":
    raise SystemExit(main())
