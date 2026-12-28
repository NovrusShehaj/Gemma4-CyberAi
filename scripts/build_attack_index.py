#!/usr/bin/env python
"""Build `data/knowledge/attack_enterprise_index.json` from MITRE's ATT&CK STIX bundle.

Offline and deterministic: download the inputs once, then run

    TAG='ATT%26CK-v18.1'   # the release the project pins (see docs/training/sft_v0.3.md)
    curl -O "https://raw.githubusercontent.com/mitre/cti/$TAG/enterprise-attack/enterprise-attack.json"
    curl -O https://raw.githubusercontent.com/mitre/cti/master/LICENSE.txt
    python scripts/build_attack_index.py --release v18.1 \
        --stix enterprise-attack.json --license LICENSE.txt

The output keeps only IDs, names, tactic membership, parent links and revocation
status, plus MITRE's copyright designation and the ATT&CK license, which the license
requires in any copy.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gemma_cyber.knowledge.attack_index import index_from_stix  # noqa: E402

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "data/knowledge/attack_enterprise_index.json"
SOURCE = ("MITRE ATT&CK Enterprise {release}, STIX 2.1 bundle "
          "https://github.com/mitre/cti/blob/ATT%26CK-{release}/enterprise-attack/enterprise-attack.json")


def attack_license_section(license_file_text: str) -> str:
    """The ATT&CK section of mitre/cti LICENSE.txt (it also carries CAPEC's)."""
    head, sep, _rest = license_file_text.partition("CAPEC")
    return (head if sep else license_file_text).strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--release", required=True, help="ATT&CK release tag, e.g. v18.1")
    ap.add_argument("--stix", required=True, type=Path, help="enterprise-attack.json")
    ap.add_argument("--license", required=True, type=Path, help="mitre/cti LICENSE.txt")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    data = args.stix.read_bytes()
    index = index_from_stix(
        json.loads(data),
        release=args.release,
        bundle_sha256=hashlib.sha256(data).hexdigest(),
        license_text=attack_license_section(args.license.read_text(encoding="utf-8")),
        source=SOURCE.format(release=args.release),
    )
    if not index["copyright"]:
        print("ERROR: no MITRE copyright marking found in the bundle", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(index, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    counts: dict[str, int] = {}
    for t in index["techniques"].values():
        counts[t["status"]] = counts.get(t["status"], 0) + 1
    print(f"wrote {args.out} — ATT&CK {args.release}: {len(index['techniques'])} techniques {counts}, "
          f"{len(index['tactics'])} tactics, ATT&CK modified {index['attack_modified']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
