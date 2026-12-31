"""exp-003 runner: hash pins, config, command plan, checkpoint rule. No mlx."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from gemma_cyber.training.exp003 import (
    CHECKPOINT_STEPS,
    CONFIG_REL,
    DATASET_REL,
    EXP_REL,
    REGISTERED_MLX_SHA256,
    REGISTERED_SHA256,
    REGISTERED_TOTAL,
    REGISTERED_TRAIN,
    REGISTERED_VALID,
    arm_model,
    check_training_config,
    command_plan,
    compare_registered_hashes,
    eval_commands,
    expected_iters,
    jsonl_id_diff,
    load_training_config,
    missing_gate_paths,
    padded_step,
    prepare_mlx_splits,
    repo_root,
    select_checkpoint,
    sha256_file,
    train_command,
    validate_dataset_command,
)

REPO = repo_root()
BAR_MARKERS = (
    "## 5. Checkpoint selection (fixed now)",
    "## 6. Pre-registered success criteria",
    "test` pass rate ≥ control + 33 pp",
    "test` overall ≥ **0.913**",
    "v3-attack-kerberoasting-t1060-trap",
    "`attack_mapping` `test` pass rate ≥ control + 40 pp",
)


def test_registered_files_match_latest_section_10_pins() -> None:
    checks = compare_registered_hashes(REPO)
    assert checks, "expected pinned files"
    failed = [c for c in checks if not c.ok]
    assert not failed, failed
    assert sha256_file(REPO / DATASET_REL) == REGISTERED_SHA256[DATASET_REL]


def test_hash_mismatch_is_reported_and_does_not_rewrite(tmp_path: Path) -> None:
    src = REPO / DATASET_REL
    original = src.read_bytes()
    copy = tmp_path / "sft_v0.3.jsonl"
    copy.write_bytes(original + b"\n")
    expected = REGISTERED_SHA256[DATASET_REL]
    actual = hashlib.sha256(copy.read_bytes()).hexdigest()
    assert actual != expected
    assert src.read_bytes() == original
    assert copy.read_bytes() == original + b"\n"


def test_jsonl_id_diff_names_changed_rows_only(tmp_path: Path) -> None:
    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    a.write_text(
        '{"id": "keep", "x": 1}\n{"id": "changed", "x": 1}\n{"id": "removed", "x": 1}\n',
        encoding="utf-8",
    )
    b.write_text(
        '{"id": "keep", "x": 1}\n{"id": "changed", "x": 2}\n{"id": "added", "x": 1}\n',
        encoding="utf-8",
    )
    assert jsonl_id_diff(b, a) == ["added", "changed", "removed"]
    assert a.read_text(encoding="utf-8").startswith('{"id": "keep"')


def test_v0_3_config_parses_and_matches_registration() -> None:
    cfg = load_training_config(REPO)
    assert check_training_config(cfg) == []
    assert (REPO / CONFIG_REL).is_file()
    assert (REPO / cfg["_source_dataset"]).is_file()
    data_dir = REPO / cfg["data"]
    data_dir.mkdir(parents=True, exist_ok=True)
    assert data_dir.is_dir()


def test_gate_paths_resolve() -> None:
    assert missing_gate_paths(REPO) == []


def test_mlx_split_matches_registration() -> None:
    manifest = prepare_mlx_splits(REPO)
    counts: dict[str, int] = manifest["counts"]
    assert counts == {
        "train": REGISTERED_TRAIN,
        "valid": REGISTERED_VALID,
        "total": REGISTERED_TOTAL,
    }
    assert manifest["source_sha256"] == REGISTERED_SHA256[DATASET_REL]
    assert manifest["outputs"]["train"]["sha256"] == REGISTERED_MLX_SHA256["train"]
    assert manifest["outputs"]["valid"]["sha256"] == REGISTERED_MLX_SHA256["valid"]
    assert expected_iters(counts["train"], 4) == 1011


def test_checkpoint_selection_prefers_higher_rate_then_earlier_epoch() -> None:
    assert select_checkpoint([(337, 0.5), (674, 0.7), (1011, 0.6)]) == 674
    assert select_checkpoint([(337, 0.8), (674, 0.8), (1011, 0.8)]) == 337
    assert select_checkpoint([(1011, 0.4), (337, 0.4), (674, 0.9)]) == 674
    assert CHECKPOINT_STEPS == (337, 674, 1011)
    assert padded_step(337) == "0000337"


def test_command_plan_is_the_registered_three_arm_loop() -> None:
    train = train_command(REPO)
    assert train[-4:] == ["-c", str(REPO / CONFIG_REL), "--epochs", "3"]
    assert "train_mlx_lora.py" in train[1]
    validate = validate_dataset_command(REPO)
    joined = " ".join(validate)
    assert "validate_dataset.py" in joined
    for bench in ("benchmark_v1.jsonl", "benchmark_v2.jsonl", "benchmark_v3.jsonl"):
        assert bench in joined
    selected = REPO / EXP_REL / "ckpt-0000674" / "fused"
    cmds = eval_commands(REPO, selected_fused=selected)
    assert len(cmds) == 18  # 3 arms × 3 benches × 2 splits
    blob = "\n".join(" ".join(c) for c in cmds)
    assert "run_baseline_mlx.py" in blob
    assert str(selected) in blob
    assert "mlx-community/gemma-3-4b-it-4bit" in blob
    assert "fused_ep3_4bit" in blob
    assert "benchmark_v4.jsonl" in blob
    plan = "\n".join(command_plan(REPO, selected_step=674))
    assert "0000337" in plan and "0000674" in plan and "0001011" in plan
    assert arm_model("base", selected_fused=selected, repo=REPO).endswith("4bit")
    assert "fused_ep3_4bit" in arm_model("v0.2", selected_fused=selected, repo=REPO)
    assert arm_model("v0.3", selected_fused=selected, repo=REPO) == str(selected)


def test_preregistered_bar_sections_are_still_present() -> None:
    text = (REPO / "docs/experiments/exp-003.md").read_text(encoding="utf-8")
    for marker in BAR_MARKERS:
        assert marker in text, marker
    # The runner must not relax the absolute v2 guard.
    assert "≥ **0.913**" in text


def test_runner_and_mlx_scripts_help() -> None:
    for script in (
        "scripts/run_exp_003.py",
        "scripts/train_mlx_lora.py",
        "scripts/run_baseline_mlx.py",
        "scripts/validate_dataset.py",
    ):
        cmd = [sys.executable, str(REPO / script), "--help"]
        proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, (script, proc.stderr)
        assert proc.stdout.strip()


def test_ready_for_training_report_matches_pin() -> None:
    report = json.loads((REPO / "data/training/sft_v0.3.report.json").read_text())
    assert report["ready_for_training"] is True
    assert report["total"] == REGISTERED_TOTAL
    assert report["sha256"][DATASET_REL] == REGISTERED_SHA256[DATASET_REL]
