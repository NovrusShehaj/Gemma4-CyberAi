#!/usr/bin/env python3
"""One-command exp-003 runner (gates + train + checkpoint select + three-arm eval).

Apple Silicon (mlx-lm) is required for train / select / eval. Gates and --dry-run
run on Linux. Pre-registration: docs/experiments/exp-003.md. Owner checklist:
experiments/exp-003-gemma3-4b-mlxlora-r16-sftv03/CHECKLIST.md.

    python scripts/run_exp_003.py              # Mac: full registered run
    python scripts/run_exp_003.py --dry-run    # gates + print remaining commands
    python scripts/run_exp_003.py --stage gates
    python scripts/run_exp_003.py --force      # overwrite existing adapters/eval
    make exp-003
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from gemma_cyber.training.exp003 import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
