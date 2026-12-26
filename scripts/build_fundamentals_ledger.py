#!/usr/bin/env python
"""Let the kernel and the real tools decide the fundamentals family's answers.

    sudo python scripts/build_fundamentals_ledger.py      # needs root (setpriv, chown)

Needs util-linux (`setpriv`), coreutils, `chage` (shadow-utils) and network access to
raw.githubusercontent.com (shadow(5) from shadow-maint). Writes
data/knowledge/fundamentals_ledger.json.

* permissions — each operation is performed as the stated uid/gid/groups with `setpriv`
  in a scratch tree, so the recorded allow/deny is the kernel's; the `ls -ln` listing in
  the prompt is the real one (paths rewritten to /srv/share);
* account aging — `chage --root` reads a scratch /etc/shadow built from each spec;
* shadow(5) — the meanings the answers state (`!` locks, `*`, field 3 = 0, inactivity)
  are checked in shadow-maint's man page source.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import fundamentals_scenarios as fs  # noqa: E402

OUT = ROOT / "data/knowledge/fundamentals_ledger.json"
SHADOW5 = "https://raw.githubusercontent.com/shadow-maint/shadow/master/man/shadow.5.xml"


def run(cmd: list[str], cwd: Path | None = None) -> tuple[int, str]:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    return p.returncode, (p.stdout + p.stderr).strip()


def as_user(uid: int, gid: int, groups: list[int], cmd: list[str]) -> tuple[int, str]:
    grp = ["--groups", ",".join(map(str, groups))] if groups else ["--clear-groups"]
    return run(["setpriv", f"--reuid={uid}", f"--regid={gid}", *grp, *cmd])


def perms(work: Path) -> dict[str, Any]:
    res: dict[str, Any] = {}
    for cid, spec in fs.PERM_SPECS.items():
        base = work / cid
        base.mkdir()
        os.chmod(base, 0o755)
        d = base / "share"
        d.mkdir()
        dmode, duid, dgid = spec["dir"]
        os.chown(d, duid, dgid)
        os.chmod(d, dmode)
        f = None
        if spec["file"]:
            name, fmode, fuid, fgid = spec["file"]
            f = d / name
            f.write_text("#!/bin/sh\necho ok\n" if name.endswith(".sh") else "data\n")
            os.chown(f, fuid, fgid)
            os.chmod(f, fmode)
        uid, gid, groups = spec["user"]
        op = spec["op"]
        result = ""
        if op == "read":
            rc, _ = as_user(uid, gid, groups, ["cat", str(f)])
        elif op == "write":
            rc, _ = as_user(uid, gid, groups, ["sh", "-c", f"echo x >> '{f}'"])
        elif op == "exec":
            rc, _ = as_user(uid, gid, groups, [str(f)])
        elif op == "list":
            rc, _ = as_user(uid, gid, groups, ["ls", str(d)])
        elif op == "readin":
            rc, _ = as_user(uid, gid, groups, ["cat", str(f)])
        elif op == "create":
            rc, _ = as_user(uid, gid, groups, ["touch", str(d / "newfile")])
        elif op == "delete":
            # unlink(2) directly: this session's PATH puts an rm wrapper first that other
            # uids can't execute, which would report a denial the kernel never made
            rc, _ = as_user(uid, gid, groups, ["python3", "-I", "-c",
                                               f"import os; os.unlink({str(f)!r})"])
            rc = 0 if rc == 0 and f and not f.exists() else 1
        elif op == "umask":
            rc, result = as_user(uid, gid, groups, [
                "sh", "-c", f"cd '{d}' && umask {spec['umask']:03o} && touch newfile && "
                            f"mkdir newdir && stat -c '%A %a %n' newfile newdir"])
            result = result.replace("\n", "; ")
        else:  # setgid
            rc, _ = as_user(uid, gid, groups, ["touch", str(d / "draft.txt")])
            _, g = run(["stat", "-c", "%g", str(d / "draft.txt")])
            result = f"{g} ({fs.GROUPS.get(int(g), g)})" if g.isdigit() else g
        if op in ("list", "readin", "create"):
            _, listing = run(["ls", "-lnd", str(d)])
            if f is not None and op == "readin":
                listing = f"$ ls -lnd /srv/share\n{listing}\n(file: {_ls(f)})"
            else:
                listing = f"$ ls -lnd /srv/share\n{listing}"
        elif op == "delete":
            _, dl = run(["ls", "-lnd", str(d)])
            listing = f"$ ls -lnd /srv/share\n{dl}\n$ ls -ln /srv/share\n{_ls_line(spec)}"
        elif op == "setgid":
            _, listing = run(["ls", "-lnd", str(d)])
        elif f is not None:
            listing = f"$ ls -ln /srv/share/{f.name}\n{_ls(f)}"
        else:
            listing = ""
        listing = listing.replace(str(d), "/srv/share")
        res[cid] = {"allowed": rc == 0, "listing": _strip_dates(listing), "result": result}
    return res


def _ls(f: Path) -> str:
    _, out = run(["ls", "-ln", str(f)])
    return _strip_dates(out.replace(str(f.parent), "/srv/share"))


def _ls_line(spec: dict[str, Any]) -> str:
    name, fmode, fuid, fgid = spec["file"]
    return f"{fs._mode_str(fmode, False)} 1 {fuid} {fgid} 5 Jun 15 10:00 {name}"


def _strip_dates(text: str) -> str:
    """Replace the real mtimes with a fixed one so the prompt doesn't change per build."""
    return re.sub(r"\b[A-Z][a-z]{2} [ \d]\d (?:\d\d:\d\d|\d{4})\b", "Jun 15 10:00", text)


def shadow(work: Path) -> dict[str, Any]:
    res: dict[str, Any] = {}
    for cid, spec in fs.SHADOW_SPECS.items():
        r = work / f"root-{cid}"
        (r / "etc").mkdir(parents=True)
        user = spec["user"]
        (r / "etc/passwd").write_text(f"{user}:x:1500:1500::/home/{user}:/bin/bash\n")
        (r / "etc/shadow").write_text(fs.shadow_line(spec) + "\n")
        os.chmod(r / "etc/shadow", 0o640)
        _, out = run(["chage", "--root", str(r), "-l", user])
        res[cid] = {"chage": re.sub(r"\t+", " ", out)}
    return res


def main() -> int:
    if os.geteuid() != 0:
        print("needs root (setpriv/chown)", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        os.chmod(work, 0o755)
        p = perms(work)
        s = shadow(work)
    with urllib.request.urlopen(SHADOW5, timeout=30) as r:  # noqa: S310 - fixed https host
        man = r.read().decode("utf-8", "replace")
    flat = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", man))
    checks = {
        "shadow5_lock": "If the password field begins with an exclamation mark ! , the "
                        "password is locked" in flat,
        "shadow5_invalid_crypt": "is not a valid result of crypt" in flat,
        "shadow5_zero_must_change": "the user must change their password the next time "
                                    "they log in to the system" in flat,
        "shadow5_inactivity": "the user cannot log in and must contact their administrator"
                              in flat,
        "shadow5_grace": "during which the password is still accepted, and the user must "
                         "update their password at the next login" in flat,
        "perm_expected": all(p[c]["allowed"] == fs.PERM_EXPECT[c] for c in fs.PERM_SPECS),
        "umask_modes": "640" in p["umask-027"]["result"] and "750" in p["umask-027"]["result"]
                       and "600" in p["umask-077"]["result"] and "700" in p["umask-077"]["result"],
        "setgid_inherit": p["setgid-dir"]["result"].startswith("2001"),
        "chage_ran": all("Password expires" in v["chage"] for v in s.values()),
    }
    _, sv = run(["setpriv", "--version"])
    _, cv = run(["chage", "--help"])
    ledger = {"schema": "gemma-cyber/fundamentals-ledger@1",
              "retrieved": dt.date.today().isoformat(),
              "tools": {"setpriv": sv.splitlines()[0] if sv else "", "kernel": os.uname().release},
              "sources": {"shadow.5": {"url": SHADOW5,
                                       "sha256": hashlib.sha256(man.encode()).hexdigest()}},
              "checks": checks, "perms": p, "shadow": s}
    OUT.write_text(json.dumps(ledger, indent=1) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    bad += [c for c in fs.PERM_SPECS if p[c]["allowed"] != fs.PERM_EXPECT[c]]
    print(f"wrote {OUT}: {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    for c in fs.PERM_SPECS:
        print(f"  {c:16s} allowed={p[c]['allowed']} {p[c]['result']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
