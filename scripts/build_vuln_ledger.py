#!/usr/bin/env python
"""Run the vulnerability-analysis scenarios through real implementations.

    python scripts/build_vuln_ledger.py [--semver-dir DIR]

Needs dpkg, gcc and binutils (`readelf`), OpenSSH's `sshd` (with /run/sshd present — the
script creates it when run as root), Node.js with the npm `semver` package (looked up from
--semver-dir, default: a `node_modules` next to this script or on NODE_PATH), and the Python
packages `packaging` and `cvss`. No network access. Writes data/knowledge/vuln_ledger.json;
`checks` compares every verdict with values written out below, and the builder refuses the
ledger if any fails.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cvss import CVSS3
from packaging.specifiers import SpecifierSet
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import vuln_scenarios as vs  # noqa: E402

OUT = ROOT / "data/knowledge/vuln_ledger.json"
SSHD = "/usr/sbin/sshd"


def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)  # noqa: S603


def node(js: str, semver_dir: str) -> Any:
    env = {**os.environ, "NODE_PATH": semver_dir}
    r = run(["node", "-e", js], env=env)
    if r.returncode:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout)


def versions(semver_dir: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in vs.VERSION_PLAN.items():
        if p["scheme"] == "dpkg":
            ge = run(["dpkg", "--compare-versions", p["installed"], "ge",
                      p.get("fixed_epoch", p["fixed"])]).returncode == 0
            r: dict[str, Any] = {"fixed": ge}
            if "fixed_epoch" in p:
                r["literal"] = run(["dpkg", "--compare-versions", p["installed"], "ge",
                                    p["fixed"]]).returncode == 0
            out[cid] = r
        elif p["scheme"] == "pep440":
            spec = SpecifierSet(p["spec"])
            out[cid] = {"in": Version(p["installed"]) in spec,
                        "filter": list(spec.filter([p["installed"], "1.0"]))}
        elif "available" in p:
            out[cid] = node(
                "const s=require('semver');"
                f"const best=s.maxSatisfying({json.dumps(p['available'])},{json.dumps(p['range'])});"
                f"console.log(JSON.stringify({{max_satisfying: best, fix_reachable: best!==null "
                f"&& s.gte(best,{json.dumps(p['fixed'])})}}))", semver_dir)
        else:
            out[cid] = node(
                "const s=require('semver');"
                f"console.log(JSON.stringify({{default: s.satisfies({json.dumps(p['installed'])},"
                f"{json.dumps(p['range'])}), include_prerelease: s.satisfies("
                f"{json.dumps(p['installed'])},{json.dumps(p['range'])},"
                "{includePrerelease:true})}))", semver_dir)
    return out


def cvss() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in vs.CVSS_PLAN.items():
        rows = []
        for v in p["vectors"]:
            c = CVSS3(v)
            rows.append({"vector": v, "score": float(c.scores()[0]), "severity": c.severities()[0],
                         "impact": float(c.isc), "exploitability": float(c.esc)})
        out[cid] = rows
    return out


def _readelf(path: Path, flags: list[str]) -> dict[str, Any]:
    typ = next(x.strip() for x in run(["readelf", "-h", str(path)]).stdout.splitlines()
               if x.strip().startswith("Type:"))
    ph = [re.sub(r"\s+", " ", x.strip()) for x in run(["readelf", "-lW", str(path)]).stdout
          .splitlines() if re.search(r"GNU_STACK|GNU_RELRO", x)]
    dyn = [re.sub(r"\s+", " ", x.strip()) for x in run(["readelf", "-dW", str(path)]).stdout
           .splitlines() if "FLAGS" in x]
    syms = sorted(set(re.findall(r"__[a-z_]+_(?:chk|fail)",
                                 run(["readelf", "--dyn-syms", "-W", str(path)]).stdout)))
    stack = next(x for x in ph if x.startswith("GNU_STACK")).split()[-2]
    relro_seg = any(x.startswith("GNU_RELRO") for x in ph)
    now = any("BIND_NOW" in x or " NOW" in x for x in dyn)
    return {"flags": flags, "type": typ, "phdrs": ph, "flags_dyn": dyn, "chk": syms,
            "pie": "DYN" in typ, "nx": "E" not in stack, "stack_flags": stack,
            "relro": "full" if relro_seg and now else ("partial" if relro_seg else "none"),
            "canary": "__stack_chk_fail" in syms,
            "fortify": any(s.endswith("_chk") for s in syms)}


def elf() -> dict[str, Any]:
    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "buf.c").write_text(vs.PROG_BUF)
        (t / "plain.c").write_text(vs.PROG_PLAIN)
        for cid, p in vs.ELF_PLAN.items():
            res: dict[str, Any] = {}
            for key, flags in (("main", p["flags"]), ("compare", p.get("compare"))):
                if flags is None:
                    continue
                exe = t / f"{cid}-{key}"
                r = run(["gcc", *flags, "-o", str(exe), str(t / f"{p['src']}.c")])
                if r.returncode:
                    raise SystemExit(r.stderr)
                res[key] = _readelf(exe, flags)
            out[cid] = res
    return out


def sshd() -> dict[str, Any]:
    Path("/run/sshd").mkdir(exist_ok=True)
    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(t / "hostkey")])
        for cid, p in vs.SSHD_PLAN.items():
            d = t / cid
            (d / "conf.d").mkdir(parents=True)
            for name, body in p.get("dropins", {}).items():
                (d / "conf.d" / name).write_text(body)
            (d / "sshd_config").write_text(f"HostKey {t / 'hostkey'}\n"
                                           + p["main"].replace("{dropins}", str(d / "conf.d")))
            res: dict[str, Any] = {}
            for ctx in p["contexts"]:
                cmd = [SSHD, "-T", "-f", str(d / "sshd_config")]
                if ctx:
                    cmd += ["-C", f"addr={ctx},user=dana,host=client,laddr=10.20.0.1,lport=22"]
                r = run(cmd)
                if r.returncode:
                    raise SystemExit(r.stderr)
                eff = dict(ln.split(" ", 1) for ln in r.stdout.splitlines() if " " in ln)
                res[str(ctx)] = {k: eff.get(k) for k in p["keys"]}
            out[cid] = res
    return out


def checks_for(L: dict[str, Any]) -> dict[str, bool]:
    c: dict[str, bool] = {}
    V = L["versions"]
    c["ver:dpkg-tilde"] = V["dpkg-tilde"] == {"fixed": False}  # ~rc2 sorts before the fix
    c["ver:dpkg-revision"] = V["dpkg-revision"] == {"fixed": False}
    c["ver:dpkg-epoch"] = V["dpkg-epoch"] == {"fixed": False, "literal": True}
    c["ver:pep440-exclusion"] = V["pep440-exclusion"]["in"] is False
    c["ver:pep440-prerelease"] = V["pep440-prerelease"]["in"] is True
    c["ver:npm-caret-zero"] = V["npm-caret-zero"] == {"max_satisfying": "0.2.9",
                                                      "fix_reachable": False}
    c["ver:npm-caret-one"] = V["npm-caret-one"] == {"max_satisfying": "1.9.9",
                                                    "fix_reachable": True}
    c["ver:npm-tilde"] = V["npm-tilde"] == {"max_satisfying": "1.2.10", "fix_reachable": False}
    c["ver:npm-prerelease"] = V["npm-prerelease"] == {"default": False,
                                                      "include_prerelease": True}
    want = {"scope-pr-low": [8.8, 9.9], "scope-pr-high": [7.2, 9.1],
            "local-vs-physical": [8.4, 6.8], "user-interaction": [6.1, 7.2], "subscores": [5.9]}
    for cid, w in want.items():
        c[f"cvss:{cid}"] = [x["score"] for x in L["cvss"][cid]] == w
    E = L["elf"]
    c["elf:default"] = E["default"]["main"]["pie"] and E["default"]["main"]["nx"] and \
        E["default"]["main"]["relro"] == "full" and E["default"]["main"]["canary"] and \
        E["default"]["main"]["fortify"]
    d = E["disabled"]["main"]
    c["elf:disabled"] = not d["pie"] and not d["nx"] and d["relro"] == "none" and \
        not d["canary"] and not d["fortify"]
    c["elf:partial-relro"] = E["partial-relro"]["main"]["relro"] == "partial"
    c["elf:no-canary-needed"] = not E["no-canary-needed"]["main"]["canary"]
    c["elf:fortify-opt"] = not E["fortify-opt"]["main"]["fortify"] and \
        E["fortify-opt"]["compare"]["fortify"]
    S = L["sshd"]
    c["sshd:first-wins"] = S["first-wins"]["None"]["passwordauthentication"] == "yes"
    c["sshd:dropin-first"] = S["dropin-first"]["None"]["passwordauthentication"] == "yes"
    c["sshd:match-scope"] = S["match-scope"]["10.20.0.5"] == {
        "passwordauthentication": "yes", "permitrootlogin": "yes"} and \
        S["match-scope"]["198.51.100.7"] == {"passwordauthentication": "no",
                                             "permitrootlogin": "no"}
    c["sshd:root-alias"] = S["root-alias"]["None"]["permitrootlogin"] == "without-password"
    return c


def main() -> int:
    from importlib.metadata import version as pkgv
    ap = argparse.ArgumentParser()
    ap.add_argument("--semver-dir", default=os.environ.get(
        "NODE_PATH", str(ROOT / "scripts/node_modules")))
    args = ap.parse_args()
    L: dict[str, Any] = {"versions": versions(args.semver_dir), "cvss": cvss(), "elf": elf(),
                         "sshd": sshd()}
    checks = checks_for(L)
    tools = {"dpkg": re.search(r"version ([\d.]+)", run(["dpkg", "--version"]).stdout).group(1),  # type: ignore[union-attr]
             "gcc": run(["gcc", "-dumpfullversion"]).stdout.strip(),
             "binutils": re.search(r"([\d.]+)$", run(["readelf", "--version"]).stdout
                                   .splitlines()[0]).group(1),  # type: ignore[union-attr]
             "openssh": re.search(r"OpenSSH_([\w.]+)", run([SSHD, "-V"]).stderr).group(1),  # type: ignore[union-attr]
             "semver": node("console.log(JSON.stringify(require('semver/package.json').version))",
                            args.semver_dir),
             "node": run(["node", "--version"]).stdout.strip(),
             "packaging": pkgv("packaging"), "cvss": pkgv("cvss")}
    ledger = {"schema": "gemma-cyber/vuln-ledger@1", "retrieved": dt.date.today().isoformat(),
              "tools": tools, "checks": checks, **L}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: {tools}; {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
