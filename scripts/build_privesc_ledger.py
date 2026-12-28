#!/usr/bin/env python
"""Evaluate the privilege-boundary scenarios with the real implementations.

    sudo python scripts/build_privesc_ledger.py

Needs root (mount namespaces, setpriv), sudo + visudo, util-linux (`unshare`, `setpriv`),
systemd's `systemd-analyze` (offline mode, no running systemd needed), libcap2-bin (`capsh`,
`setcap`, `getcap`) and acl (`setfacl`, `getfacl`). Network only to raw.githubusercontent.com (glibc's
source, which explains the env_keep row). The host's sudoers, passwd
and group files are never modified: each sudo scenario bind-mounts its own copies inside a
private mount namespace. Writes data/knowledge/privesc_ledger.json; `checks` compares every
verdict with values written out below, and the builder refuses the ledger if any fails.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gemma_cyber.data import privesc_scenarios as ps  # noqa: E402

OUT = ROOT / "data/knowledge/privesc_ledger.json"


def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)  # noqa: S603


def _accounts(t: Path) -> None:
    passwd = Path("/etc/passwd").read_text() + "".join(
        f"{u}:x:{uid}:{uid}::/home/{u}:/bin/bash\n" for u, (uid, _) in ps.USERS.items())
    group = Path("/etc/group").read_text() + "".join(
        f"{u}:x:{uid}:\n" for u, (uid, _) in ps.USERS.items())
    members = ",".join(u for u, (_, g) in ps.USERS.items() if "ops" in g)
    group += f"ops:x:2100:{members}\n"
    shadow = Path("/etc/shadow").read_text() + "".join(
        f"{u}:*:20000:0:99999:7:::\n" for u in ps.USERS)  # '*': no password can log in
    (t / "passwd").write_text(passwd)
    (t / "group").write_text(group)
    (t / "shadow").write_text(shadow)
    (t / "shadow").chmod(0o640)
    (t / "sudoers.d").mkdir()


def _in_ns(t: Path, sudoers: str, commands: list[str]) -> list[dict[str, Any]]:
    """Run shell commands in a private mount namespace with the scenario's files mounted."""
    (t / "sudoers").write_text(sudoers)
    (t / "sudoers").chmod(0o440)
    chk = run(["visudo", "-c", "-f", str(t / "sudoers")])
    if chk.returncode:
        raise SystemExit(f"visudo rejected the policy: {chk.stdout}{chk.stderr}")
    script = "\n".join([
        f"mount --bind {t}/passwd /etc/passwd", f"mount --bind {t}/group /etc/group",
        f"mount --bind {t}/shadow /etc/shadow",
        f"mount --bind {t}/sudoers /etc/sudoers", f"mount --bind {t}/sudoers.d /etc/sudoers.d"]
        + [f"{c} > {t}/out{i} 2> {t}/err{i}; echo $? > {t}/rc{i}" for i, c in enumerate(commands)])
    r = run(["unshare", "--mount", "sh", "-c", script])
    if r.returncode:
        raise SystemExit(r.stderr)
    return [{"out": (t / f"out{i}").read_text(), "err": (t / f"err{i}").read_text(),
             "rc": int((t / f"rc{i}").read_text())} for i in range(len(commands))]


def sudo() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ps.SUDO_PLAN.items():
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            _accounts(t)
            cmds = [shlex.join(["sudo", "-l", "-U", u, "-h", h] + (["-u", ru] if ru else []) + argv)
                    for u, h, ru, argv in p["queries"]]
            if p.get("list"):
                cmds.append(shlex.join(["sudo", "-l", "-U", p["list"], "-h", "web01"]))
            res = _in_ns(t, p["policy"], cmds)
        qs = [{"allowed": x["rc"] == 0, "out": x["out"].strip()} for x in res[:len(p["queries"])]]
        r: dict[str, Any] = {"queries": qs}
        if p.get("list"):
            r["listing"] = [ln.rstrip() for ln in res[-1]["out"].splitlines() if ln.strip()]
        out[cid] = r
    return out


def env() -> dict[str, Any]:
    out: dict[str, Any] = {}
    uid = ps.USERS["alice"][0]
    caller = " ".join(f"{k}={shlex.quote(v)}" for k, v in ps.CALLER_ENV.items())
    for cid, p in ps.ENV_PLAN.items():
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            _accounts(t)
            policy = "\n".join(p["defaults"]) + "\nalice ALL=(nobody) NOPASSWD: /usr/bin/env\n"
            cmd = (f"env -i {caller} setpriv --reuid={uid} --regid={uid} --clear-groups "
                   "sudo -n -u nobody /usr/bin/env")
            res = _in_ns(t, policy, [cmd])[0]
        if res["rc"]:
            raise SystemExit(f"{cid}: {res['err']}")
        seen = dict(ln.split("=", 1) for ln in res["out"].splitlines() if "=" in ln)
        out[cid] = {"env": {k: seen.get(k) for k in ("REPORT_MODE", "PATH", "LD_PRELOAD",
                                                     "SUDO_USER")}}
    return out


def units() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ps.UNIT_PLAN.items():
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "report-sync.service"
            f.write_text(ps.UNIT_BASE + p["extra"])
            r = run(["systemd-analyze", "security", "--offline=true", "--no-pager", str(f)])
        m = re.search(r"Overall exposure level for report-sync\.service: ([\d.]+) (\w+)", r.stdout)
        if not m:
            raise SystemExit(r.stdout + r.stderr)
        failing = []
        for ln in r.stdout.splitlines():
            if ln.startswith("✗"):
                parts = re.split(r"\s{2,}", ln[1:].strip())
                failing.append({"name": parts[0], "desc": parts[1] if len(parts) > 1 else "",
                                "weight": float(parts[-1]) if len(parts) > 2 else None})
        out[cid] = {"score": float(m.group(1)), "verdict": m.group(2), "failing": failing}
    return out


def caps() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cid, p in ps.CAP_PLAN.items():
        if "mask" in p:
            raw = run(["capsh", f"--decode={p['mask']}"]).stdout.strip()
            out[cid] = {"raw": raw, "decoded": raw.split("=", 1)[1].split(",")}
        elif p.get("file"):
            with tempfile.TemporaryDirectory() as tmp:
                b = Path(tmp) / "webd"
                b.write_bytes(Path("/usr/bin/true").read_bytes())
                b.chmod(0o755)
                run(["setcap", "cap_net_bind_service=+ep", str(b)])
                g = run(["getcap", str(b)]).stdout.strip().replace(str(b), "/usr/local/sbin/webd")
            out[cid] = {"getcap": g}
        else:
            st = run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "grep", "-E",
                      "^Cap(Inh|Prm|Eff|Bnd|Amb)", "/proc/self/status"]).stdout
            out[cid] = {"status": [re.sub(r"\s+", " ", x) for x in st.splitlines()]}
    return out


def acl() -> dict[str, Any]:
    out: dict[str, Any] = {}
    nobody = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        t.chmod(0o755)
        f = t / "report.csv"
        f.write_text("id,total\n")
        f.chmod(0o640)
        run(["setfacl", "-m", "u:nobody:rw", str(f)])
        run(["chmod", "g-w", str(f)])
        g = run(["getfacl", "report.csv"], cwd=t).stdout
        w = run(nobody + ["sh", "-c", f"echo 7,9 >> {f}"]).returncode == 0
        out["mask-chmod"] = _acl_rec("report.csv", g, w)
        d = t / "share"
        d.mkdir()
        d.chmod(0o755)
        run(["setfacl", "-d", "-m", "u:nobody:rwx", str(d)])
        run(["python3", "-I", "-c", f"open({str(d / 'out.txt')!r}, 'w').write('ok\\n')"])
        g = run(["getfacl", "share/out.txt"], cwd=t).stdout
        w = run(nobody + ["sh", "-c", f"echo more >> {d / 'out.txt'}"]).returncode == 0
        out["default-acl"] = _acl_rec("share/out.txt", g, w)
    return out


def _acl_rec(path: str, getfacl: str, write_ok: bool) -> dict[str, Any]:
    lines = [ln.rstrip() for ln in getfacl.splitlines() if ln.strip()]
    entry = next(ln for ln in lines if ln.startswith("user:nobody:"))
    return {"path": path, "getfacl": lines, "entry": entry.split("\t")[0].split("#")[0].strip(),
            "effective": entry.split("#effective:")[1] if "#effective:" in entry else
            entry.split(":")[2], "write_ok": write_ok}


GLIBC = "https://raw.githubusercontent.com/bminor/glibc/release/2.39/master"


def sources() -> dict[str, Any]:
    """glibc's list of variables removed for setuid programs (explains the env-keep row)."""
    import hashlib
    import urllib.request
    texts = {}
    for name in ("sysdeps/generic/unsecvars.h", "elf/dl-support.c"):
        with urllib.request.urlopen(f"{GLIBC}/{name}", timeout=30) as r:  # noqa: S310
            texts[name] = r.read().decode()
    u, d = texts["sysdeps/generic/unsecvars.h"], texts["elf/dl-support.c"]
    return {"glibc_unsecvars": {
        "url": f"{GLIBC}/sysdeps/generic/unsecvars.h",
        "sha256": hashlib.sha256(u.encode()).hexdigest(),
        "text_checks": {"removed_for_suid": "Environment variable to be removed for SUID "
                                            "programs" in u,
                        "ld_preload": '"LD_PRELOAD\\0"' in u,
                        "ld_library_path": '"LD_LIBRARY_PATH\\0"' in u,
                        "unset_at_startup": "UNSECURE_ENVVARS" in d and "__unsetenv" in d}}}


def checks_for(L: dict[str, Any]) -> dict[str, bool]:
    c: dict[str, bool] = {}
    want = {"last-match-deny": [False, True], "last-match-allow": [True],
            "exact-args": [True, False, False], "empty-args": [True, False],
            "no-args": [True, True], "wildcard-args": [True, True], "runas": [True, False],
            "group-nopasswd": [True, False], "host-field": [False, True]}
    for cid, w in want.items():
        c[f"sudo:{cid}"] = [x["allowed"] for x in L["sudo"][cid]["queries"]] == w
    c["sudo:nopasswd-listed"] = any("NOPASSWD" in x for x in
                                    L["sudo"]["group-nopasswd"]["listing"])
    E = L["env"]
    sp = "/usr/sbin:/usr/bin:/sbin:/bin"
    c["env:reset"] = E["env-reset"]["env"]["REPORT_MODE"] is None and \
        E["env-reset"]["env"]["PATH"] == sp and E["env-reset"]["env"]["LD_PRELOAD"] is None
    c["env:keep-var"] = E["env-keep-var"]["env"]["REPORT_MODE"] == "full" and \
        E["env-keep-var"]["env"]["LD_PRELOAD"] is None
    # glibc strips LD_PRELOAD from setuid programs, so env_keep has nothing to keep
    c["env:keep-preload-stripped"] = E["env-keep-preload"]["env"]["LD_PRELOAD"] is None
    c["src:glibc-unsecvars"] = all(L["sources"]["glibc_unsecvars"]["text_checks"].values())
    c["env:ran-as-alice"] = all(v["env"]["SUDO_USER"] == "alice" for v in E.values())
    U = L["units"]
    s = {k: v["score"] for k, v in U.items()}
    c["units:order"] = s["bare"] > s["user-nnp"] > s["fs-ro"] > s["hardened"] and \
        s["bind-cap"] < s["user-nnp"]
    names = {k: {x["name"] for x in v["failing"]} for k, v in U.items()}
    c["units:bare-flags"] = {"User=/DynamicUser=", "NoNewPrivileges=", "ProtectSystem="} <= \
        names["bare"]
    c["units:nnp-cleared"] = "NoNewPrivileges=" not in names["user-nnp"] and \
        "User=/DynamicUser=" not in names["user-nnp"]
    c["units:fs-cleared"] = not {"ProtectSystem=", "ProtectHome=", "PrivateTmp="} & \
        names["fs-ro"]
    C = L["caps"]
    c["caps:decode"] = C["decode-bind"]["decoded"] == ["cap_net_bind_service"] and \
        C["decode-net"]["decoded"] == ["cap_net_admin", "cap_net_raw"]
    c["caps:file"] = C["file-cap"]["getcap"].endswith("cap_net_bind_service=ep")
    sets = {x.split()[0].rstrip(":"): int(x.split()[1], 16) for x in C["sets"]["status"]}
    c["caps:sets"] = all(sets[k] == 0 for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")) and \
        sets["CapBnd"] != 0
    A = L["acl"]
    c["acl:mask-chmod"] = A["mask-chmod"]["effective"] == "r--" and not A["mask-chmod"]["write_ok"]
    c["acl:default"] = A["default-acl"]["effective"] == "rw-" and A["default-acl"]["write_ok"]
    return c


def version(cmd: list[str], pat: str) -> str:
    r = run(cmd)
    m = re.search(pat, r.stdout + r.stderr)
    return m.group(1) if m else "?"


def main() -> int:
    L: dict[str, Any] = {"sudo": sudo(), "env": env(), "units": units(), "caps": caps(),
                         "acl": acl(), "sources": sources()}
    checks = checks_for(L)
    tools = {"sudo": version(["sudo", "-V"], r"Sudo version ([\w.]+)"),
             "systemd": version(["systemd-analyze", "--version"], r"systemd (\d+)"),
             "libcap": version(["dpkg-query", "-W", "-f", "${Version}", "libcap2-bin"],
                               r"([\w.:~+-]+)"),
             "acl": version(["getfacl", "--version"], r"([\d.]+)"),
             "kernel": version(["uname", "-r"], r"(\S+)")}
    ledger = {"schema": "gemma-cyber/privesc-ledger@1",
              "retrieved": dt.date.today().isoformat(), "tools": tools, "checks": checks, **L}
    OUT.write_text(json.dumps(ledger, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    bad = [k for k, v in checks.items() if not v]
    print(f"wrote {OUT}: {tools}; {sum(checks.values())}/{len(checks)} checks; failed: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
