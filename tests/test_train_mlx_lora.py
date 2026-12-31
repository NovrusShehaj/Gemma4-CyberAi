"""train_mlx_lora.py --dry-run must prep data without mlx (Linux-safe)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "train_mlx_lora.py"
_spec = importlib.util.spec_from_file_location("train_mlx_lora", _SCRIPT)
assert _spec and _spec.loader
train_mlx_lora = importlib.util.module_from_spec(_spec)
sys.modules["train_mlx_lora"] = train_mlx_lora
_spec.loader.exec_module(train_mlx_lora)

REPO = Path(__file__).resolve().parent.parent


def test_dry_run_prepares_v0_3_split_without_mlx(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    src_cfg = yaml.safe_load(
        (REPO / "configs/training/mlx_lora_gemma3_4b_v0.3.yaml").read_text(encoding="utf-8")
    )
    src_cfg["data"] = str(tmp_path / "mlx")
    cfg_path = tmp_path / "mlx_lora_gemma3_4b_v0.3.yaml"
    cfg_path.write_text(yaml.safe_dump(src_cfg, sort_keys=False), encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        ["train_mlx_lora.py", "-c", str(cfg_path), "--dry-run", "--epochs", "3"],
    )
    rc = train_mlx_lora.main()
    assert rc == 0
    train_lines = (tmp_path / "mlx" / "train.jsonl").read_text(encoding="utf-8").splitlines()
    valid_lines = (tmp_path / "mlx" / "valid.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(train_lines) == 1348
    assert len(valid_lines) == 180
    materialised = tmp_path / "_mlx_config_mlx_lora_gemma3_4b_v0.3.yaml"
    dumped = yaml.safe_load(materialised.read_text(encoding="utf-8"))
    assert dumped["iters"] == 1011
    assert "_source_dataset" not in dumped  # wrapper-only key
    assert dumped["mask_prompt"] is True
    assert dumped["adapter_path"].endswith("mlx_adapters")
