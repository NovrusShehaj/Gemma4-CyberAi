#!/usr/bin/env python
"""Check `data/knowledge/security_facts.json` against MITRE ATT&CK (offline index).

Exit 0 when every error is a reviewed one (`verify.REVIEWED_FINDINGS`, reported as such;
warnings are printed but allowed), 1 when there is any other error.

    python scripts/verify_fact_registry.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gemma_cyber.knowledge.attack_index import load_attack_index  # noqa: E402
from gemma_cyber.knowledge.facts import load_fact_registry  # noqa: E402
from gemma_cyber.knowledge.verify import REVIEWED_FINDINGS, verify_registry  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--registry", type=Path, default=None)
    ap.add_argument("--index", type=Path, default=None)
    args = ap.parse_args(argv)

    registry = load_fact_registry(args.registry)
    index = load_attack_index(args.index)
    findings = verify_registry(registry, index)
    for f in findings:
        reviewed = f.severity == "error" and (f.key, f.check) in REVIEWED_FINDINGS
        print(f"{f}  (reviewed, expected)" if reviewed else f)
    errors = [f for f in findings if f.severity == "error"]
    new = [f for f in errors if (f.key, f.check) not in REVIEWED_FINDINGS]
    print(f"\n{len(registry.attack_techniques)} techniques + {len(registry.obsolete_ids)} "
          f"obsolete IDs checked against ATT&CK (modified {index.attack_modified}): "
          f"{len(new)} error(s), {len(errors) - len(new)} reviewed error(s), "
          f"{len(findings) - len(errors)} warning(s)")
    stale = REVIEWED_FINDINGS - {(f.key, f.check) for f in errors}
    if stale:
        print(f"note: reviewed findings no longer reported: {sorted(stale)}")
    return 1 if new else 0


if __name__ == "__main__":
    raise SystemExit(main())
