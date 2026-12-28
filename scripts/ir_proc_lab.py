"""Live-response lab: run as PID 1 of a fresh PID + mount + network namespace.

    unshare --pid --fork --mount-proc --net --mount python3 -I scripts/ir_proc_lab.py

build_ir_ledger.py runs it as root. It mounts private tmpfs on /dev/shm and /tmp (nothing
outside the namespace is touched), starts the suspicious processes the incident-response
scenarios describe, always in the same order so PIDs are reproducible, then records what
the standard triage commands (`ps`, `readlink /proc/PID/*`, `ss`, `/proc/PID/environ`,
`/proc/PID/maps`, `/proc/PID/fd`) report. Prints JSON.
"""

import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any

SLEEP = shutil.which("sleep") or "/usr/bin/sleep"
PY = next((p for p in ("/usr/bin/python3.12", "/usr/bin/python3") if os.path.exists(p)),
          sys.executable)
AGENT = "import subprocess, time\nsubprocess.Popen(['sh', '-c', 'sleep 900; true'])\ntime.sleep(900)\n"
NETMON = ("import socket, time\ns = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, "
          "socket.htons(3))\ntime.sleep(900)\n")
LIBZ = next((p for p in ("/usr/lib/x86_64-linux-gnu/libz.so.1", "/lib/x86_64-linux-gnu/libz.so.1",
                         "/usr/lib/aarch64-linux-gnu/libz.so.1") if os.path.exists(p)), None)


def sh(cmd: str) -> str:
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=False).stdout


def bg(cmd: str) -> None:
    subprocess.Popen(["bash", "-c", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)
    time.sleep(0.15)


def main() -> None:
    os.chdir("/")
    sh("ip link set lo up; mount -t tmpfs tmpfs /dev/shm; mount -t tmpfs tmpfs /tmp; "
       "mount -t tmpfs tmpfs /opt; "
       f"mkdir -p /dev/shm/.x /tmp/audit /opt/backup-agent /opt/netmon; "
       f"cp {SLEEP} /dev/shm/.x/updater; cp {LIBZ} /dev/shm/.x/libsys.so; "
       f"cp {SLEEP} /dev/shm/.x/systemd-journald-helper")
    with open("/opt/backup-agent/agent.py", "w") as fh:
        fh.write(AGENT)
    with open("/opt/netmon/netmon.py", "w") as fh:
        fh.write(NETMON)
    bg("sleep 900 | (exec -a '[kworker/1:3-events]' cat)")
    bg("sleep 900 | (exec -a 'sshd: admin [priv]' cat)")
    bg("cd /dev/shm/.x && exec ./updater 900")
    bg("exec setpriv --reuid=33 --regid=33 --clear-groups socat TCP4-LISTEN:4444,fork,reuseaddr "
       "SYSTEM:true")
    bg(f"cp {SLEEP} /tmp/.cache-upd && exec /tmp/.cache-upd 900")
    time.sleep(0.2)
    os.unlink("/tmp/.cache-upd")
    with open("/tmp/audit/session-trail.log", "w") as fh:
        fh.write("2026-03-02T23:05:11Z deploy: session opened from 203.0.113.40\n"
                 "2026-03-02T23:06:40Z deploy: sudo -i\n")
    bg("exec 9</tmp/audit/session-trail.log; exec sleep 900")
    time.sleep(0.2)
    os.unlink("/tmp/audit/session-trail.log")
    bg("bash -c 'sleep 900 & exit 0'")
    bg("exec env HISTFILE=/dev/null HISTSIZE=0 sleep 900")
    bg("exec env LD_PRELOAD=/dev/shm/.x/libsys.so sleep 900")
    bg(f"exec -a backup-agent {PY} /opt/backup-agent/agent.py --daemon")
    bg(f"exec -a netmon {PY} /opt/netmon/netmon.py")
    bg("exec /dev/shm/.x/systemd-journald-helper 900")
    time.sleep(0.8)
    ps = sh("ps -eo pid,ppid,user,comm,args --sort pid")
    rows = []
    for ln in ps.splitlines()[1:]:
        f = ln.split(None, 4)
        if len(f) == 5 and not f[4].startswith(("ps -eo", "bash -c ps")) and \
                "ir_proc_lab" not in f[4]:
            rows.append({"pid": int(f[0]), "ppid": int(f[1]), "user": f[2], "comm": f[3],
                         "args": f[4]})

    def find(pred) -> dict:
        return next(r for r in rows if pred(r))

    sel = {
        "fake-kworker": find(lambda r: r["args"] == "[kworker/1:3-events]"),
        "fake-sshd": find(lambda r: r["args"] == "sshd: admin [priv]"),
        "shm-binary": find(lambda r: r["comm"] == "updater"),
        "listener": find(lambda r: r["comm"] == "socat"),
        "deleted-exe": find(lambda r: r["args"].startswith("/tmp/.cache-upd")),
        "deleted-open-file": find(lambda r: r["args"] == "sleep 900" and
                                  "session-trail" in sh(f"ls -l /proc/{r['pid']}/fd")),
        "orphan": find(lambda r: r["args"] == "sleep 900" and r["ppid"] == 1 and
                       "session-trail" not in sh(f"ls -l /proc/{r['pid']}/fd") and
                       "HISTFILE" not in sh(f"tr '\\0' '\\n' < /proc/{r['pid']}/environ")),
        "environ": find(lambda r: "HISTFILE=/dev/null" in
                        sh(f"tr '\\0' '\\n' < /proc/{r['pid']}/environ")),
        "preload": find(lambda r: "libsys.so" in sh(f"cat /proc/{r['pid']}/maps")),
        "child-shell": find(lambda r: r["args"].startswith("backup-agent")),
        "packet-socket": find(lambda r: r["args"].startswith("netmon")),
        "comm-truncation": find(lambda r: r["comm"] == "systemd-journal"),
    }
    out: dict[str, Any] = {"ps": rows, "cases": {}}
    for cid, r in sel.items():
        p = r["pid"]
        d: dict[str, Any] = {"row": r, "exe": sh(f"readlink /proc/{p}/exe").strip(),
             "cwd": sh(f"readlink /proc/{p}/cwd").strip()}
        if cid == "environ":
            d["environ"] = [x for x in sh(f"tr '\\0' '\\n' < /proc/{p}/environ").splitlines()
                            if x.startswith(("HIST", "LD_"))]
        if cid == "preload":
            d["environ"] = [x for x in sh(f"tr '\\0' '\\n' < /proc/{p}/environ").splitlines()
                            if x.startswith("LD_")]
            d["maps"] = sorted({ln.split()[-1] for ln in sh(f"cat /proc/{p}/maps").splitlines()
                                if "libsys" in ln})
        if cid == "deleted-open-file":
            d["fds"] = [x for x in sh(f"find /proc/{p}/fd -printf '%f -> %l\\n'").splitlines()
                        if "deleted" in x]
            fd = d["fds"][0].split()[0]
            d["recovered"] = sh(f"cat /proc/{p}/fd/{fd}")
        if cid == "deleted-exe":
            d["exe_hash"] = sh(f"sha256sum /proc/{p}/exe").split()[0]
            d["sleep_hash"] = sh(f"sha256sum {SLEEP}").split()[0]
        if cid == "listener":
            d["ss"] = [x for x in sh("ss -tlnp").splitlines() if ":4444" in x]
        if cid == "packet-socket":
            d["ss"] = [x for x in sh("ss -0 -p").splitlines() if f"pid={p}," in x]
        if cid == "child-shell":
            kids = [r2 for r2 in rows if r2["ppid"] == p]
            d["children"] = kids
            d["grandchildren"] = [r2 for r2 in rows if any(r2["ppid"] == k["pid"] for k in kids)]
        out["cases"][cid] = d
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
