#!/usr/bin/env python
"""Run the web-security scenarios in real Chromium and record the outcomes.

    python scripts/build_web_ledger.py

Needs Node.js with Playwright and its Chromium (both preinstalled in the build image); no
network. Writes data/knowledge/web_ledger.json. `checks` compares every outcome with the
behaviour the scenario was designed to show; the builder refuses the ledger if any fails.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import web_scenarios as ws  # noqa: E402

OUT = ROOT / "data/knowledge/web_ledger.json"
RUNNER = ROOT / "scripts/web_ledger_runner.cjs"


def expected(results: dict[str, Any]) -> dict[str, bool]:
    checks: dict[str, bool] = {}
    for cid, p in ws.CORS_PLAN.items():
        res = results[f"cors-{cid}"]["evals"][0]
        ok = bool(res.get("ok")) == p["readable"]
        if p.get("header"):
            ok = ok and (res.get("header") is not None) == ("Access-Control-Expose-Headers"
                                                            in p["headers"])
        checks[f"cors-{cid}"] = ok
    methods = [x["method"] for x in results["cors-preflight-missing"]["log"]
               if x["path"] == "/v1/account"]
    checks["cors-preflight-blocks-put"] = methods == ["OPTIONS"]
    checks["cors-no-acao-still-sent"] = any(
        x["path"] == "/v1/account" for x in results["cors-no-acao"]["log"])
    want_leak = {"default": False, "no-referrer": False, "unsafe-url": True, "origin": False,
                 "same-origin": False, "strict-origin": False, "nrwd": True, "meta": False,
                 "attr": True}
    for cid in ws.REF_PLAN:
        cdn = next((x["referer"] for x in results[f"ref-{cid}"]["log"]
                    if x["host"] == "cdn.example"), None)
        checks[f"ref-{cid}"] = (cdn is not None and ws.TOKEN in cdn) == want_leak[cid]
    want_frame = {"none": True, "deny": False, "sameorigin-cross": False, "sameorigin-same": True,
                  "allow-from": True, "meta": True, "lowercase": False}
    target = f"{ws.APP}/settings/delete-account"
    for cid in ws.FRAME_PLAN:
        frames = results[f"frame-{cid}"]["frames"] or []
        checks[f"frame-{cid}"] = any(u.startswith(target) for u in frames) == want_frame[cid]
    stored_want = {"host-only": {"sid"}, "domain": {"sid"}, "leading-dot": {"sid"},
                   "foreign-domain": set(), "httponly": {"sid", "theme"},
                   "secure-http": {"theme"}, "path": {"sid"}, "two-paths": {"sid"},
                   "expired": {"theme"}, "delete": set()}
    for cid in ws.COOKIE_PLAN:
        names = {c["name"] for c in results[f"cookie-{cid}"]["cookies"]}
        checks[f"cookie-{cid}"] = names == stored_want[cid]
    urls = results["url-all"]["evals"][0]
    want_host = {"userinfo": "evil.example", "suffix": "trusted.example.evil.net",
                 "backslash": "evil.example", "protocol-relative": "evil.example",
                 "slash-backslash": "evil.example", "uppercase": "trusted.example",
                 "port-userinfo": "evil.example", "fragment": "trusted.example",
                 "relative-ok": "shop.example"}
    for cid in ws.URL_PLAN:
        checks[f"url-{cid}"] = urls[cid].get("host") == want_host[cid]
    return checks


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        spec_file = Path(tmp) / "specs.json"
        spec_file.write_text(json.dumps(ws.all_specs()))
        p = subprocess.run(["node", str(RUNNER), str(spec_file)], capture_output=True,  # noqa: S603,S607
                           text=True, timeout=900, check=False)
    if p.returncode != 0:
        print(p.stderr, file=sys.stderr)
        return 1
    results = json.loads(p.stdout)
    chromium = results.pop("_chromium")
    checks = expected(results)
    ledger = {"schema": "gemma-cyber/web-ledger@1", "retrieved": dt.date.today().isoformat(),
              "tools": {"chromium": chromium, "driver": "Playwright (Node)"},
              "checks": checks, "results": results}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: Chromium {chromium}; {sum(checks.values())}/{len(checks)} checks; "
          f"failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
