"""Vulnerability-analysis scenarios for the sft_v0.3 vulnerability_analysis family.

Every verdict an answer states comes from a real implementation
(scripts/build_vuln_ledger.py → data/knowledge/vuln_ledger.json):

* **is this installed version affected?** — `dpkg --compare-versions` for Debian/Ubuntu
  versions, Python `packaging` (PEP 440) specifiers, and npm's `semver` package for ranges;
* **CVSS v3.1 arithmetic** — the `cvss` library (Red Hat's reference implementation);
* **binary hardening** — small programs compiled with gcc under different flags, read back
  with `readelf`;
* **effective sshd configuration** — `sshd -T` (OpenSSH) on the scenario's config files.

The benchmark's vulnerability items (`RESERVED`) are not taught here.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
LEDGER_PATH = _ROOT / "data/knowledge/vuln_ledger.json"

RESERVED: dict[str, str] = {
    "v1 vuln-0001 / v2 vuln-0101 / vuln-0102": "prioritising by CVSS, exposure and exploitation",
    "v2 vuln-0103": "a scanner finding for TLS 1.0 support",
    "v2 vuln-0104": "banner-based scanner results and backported fixes",
    "v2 vuln-0105": "what a zero-day is",
    "v2 vuln-0106": "compensating controls when a patch can't be applied",
    "v1 ctf-0001 / v2 ctf-0104": "upload flaws, stack overflows and their exploitation",
}


@dataclass
class VulnCase:
    id: str
    kind: str
    sub: str
    prompt: str
    answer: str
    facts: dict[str, Any] = field(default_factory=dict)
    difficulty: str = "intermediate"


def load_vuln_ledger(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or LEDGER_PATH, encoding="utf-8") as fh:
        ledger: dict[str, Any] = json.load(fh)
    bad = [k for k, v in ledger["checks"].items() if not v]
    if bad:
        raise ValueError(f"vuln ledger has failed checks: {bad}")
    return ledger


def _pick(rng: random.Random, options: list[str]) -> str:
    return options[rng.randrange(len(options))]


# ----------------------------------------------------------------------------------
# 1. is this version affected?
# ----------------------------------------------------------------------------------

#: id -> scheme, data, question
VERSION_PLAN: dict[str, dict[str, Any]] = {
    "dpkg-tilde": {"scheme": "dpkg", "pkg": "libfoo3", "installed": "2.4.1~rc2-1",
                   "fixed": "2.4.1-1",
                   "ask": "The security notice says the flaw is fixed in `2.4.1-1`. A host has "
                          "`2.4.1~rc2-1`. Fixed?"},
    "dpkg-revision": {"scheme": "dpkg", "pkg": "libssl3", "installed": "3.0.13-0ubuntu3.4",
                      "fixed": "3.0.13-0ubuntu3.10",
                      "ask": "The notice says fixed in `3.0.13-0ubuntu3.10`; the host has "
                             "`3.0.13-0ubuntu3.4`. A colleague says `.4` is the later build. "
                             "Fixed?"},
    "dpkg-epoch": {"scheme": "dpkg", "pkg": "imgtool", "installed": "1:2.10-3",
                   "fixed": "2.12-1", "fixed_epoch": "1:2.12-1",
                   "ask": "A report lists the fix as `2.12-1`. The host shows `1:2.10-3`, and "
                          "`apt-cache policy` shows every version of this package carries "
                          "epoch `1:`. Fixed?"},
    "pep440-exclusion": {"scheme": "pep440", "pkg": "fastparse", "installed": "2.1.5",
                         "spec": ">=2.0,!=2.1.*,<3",
                         "ask": "An advisory lists the affected range as `>=2.0,!=2.1.*,<3` (the "
                                "2.1 line was never vulnerable). The lockfile pins `2.1.5`. "
                                "Affected?"},
    "pep440-prerelease": {"scheme": "pep440", "pkg": "fastparse", "installed": "1.1rc1",
                          "spec": ">=1.0,<1.2",
                          "ask": "The SBOM lists `1.1rc1`; the advisory's affected range is "
                                 "`>=1.0,<1.2`. Affected?"},
    "npm-caret-zero": {"scheme": "npm", "pkg": "tiny-tmpl", "range": "^0.2.3", "fixed": "0.3.0",
                       "available": ["0.2.3", "0.2.9", "0.3.0", "0.3.4"],
                       "ask": "`package.json` has `\"tiny-tmpl\": \"^0.2.3\"`; the fix shipped "
                              "in `0.3.0`. Will `npm update` pick it up?"},
    "npm-caret-one": {"scheme": "npm", "pkg": "req-lite", "range": "^1.4.0", "fixed": "1.9.9",
                      "available": ["1.4.0", "1.8.2", "1.9.9", "2.0.1"],
                      "ask": "`package.json` has `\"req-lite\": \"^1.4.0\"`; the fix is in "
                             "`1.9.9`. Will `npm update` pick it up?"},
    "npm-tilde": {"scheme": "npm", "pkg": "date-fmt", "range": "~1.2.3", "fixed": "1.3.0",
                  "available": ["1.2.3", "1.2.10", "1.3.0"],
                  "ask": "`package.json` has `\"date-fmt\": \"~1.2.3\"`; the fix is in "
                         "`1.3.0`. Will an update reach it?"},
    "npm-prerelease": {"scheme": "npm", "pkg": "zip-stream-x", "installed": "1.1.0-rc.1",
                       "range": ">=1.0.0 <1.2.0",
                       "ask": "A scanner that uses `semver.satisfies()` checks the installed "
                              "`1.1.0-rc.1` against the advisory's affected range "
                              "`>=1.0.0 <1.2.0`. What does it report?"},
}

VERSION_WHY: dict[str, str] = {
    "dpkg-tilde": "In Debian versions `~` sorts *before* everything, even the end of the "
                  "string, so a `~rc2` release candidate comes before the final `2.4.1-1` — "
                  "the release that contains the fix",
    "dpkg-revision": "dpkg compares the numeric parts as numbers, not text: `3.10` is later "
                     "than `3.4`, so the host is still behind the fix",
    "dpkg-epoch": "The epoch outranks everything after it. Compared literally, `1:2.10-3` is "
                  "newer than `2.12-1` — but the report just omitted the epoch; the real fixed "
                  "version is `1:2.12-1`, and against that the host is older. Always compare "
                  "with the epoch the package actually uses",
    "pep440-exclusion": "`!=2.1.*` removes the whole 2.1 series from the range, so `2.1.5` is "
                        "outside it even though it lies between 2.0 and 3",
    "pep440-prerelease": "PEP 440 places `1.1rc1` after 1.0 and before 1.1, so it is inside "
                         "`>=1.0,<1.2` and the advisory applies. When an installer *picks* a "
                         "version, `packaging` drops pre-releases if a final release also fits "
                         "— but that is about selection, not about whether a version you "
                         "already run is affected",
    "npm-caret-zero": "For `0.x` versions a caret only allows changes to the *patch* number: "
                      "`^0.2.3` means `>=0.2.3 <0.3.0`. The fixed `0.3.0` is outside the range, "
                      "so updates stay on a vulnerable 0.2.x — change the range itself",
    "npm-caret-one": "From 1.0.0 on, a caret allows any minor and patch update below the next "
                     "major: `^1.4.0` means `>=1.4.0 <2.0.0`, which includes `1.9.9`",
    "npm-tilde": "A tilde allows patch updates only: `~1.2.3` means `>=1.2.3 <1.3.0`, so the "
                 "range tops out at 1.2.x",
    "npm-prerelease": "By default `semver` excludes pre-release versions from a range unless "
                      "the range itself names a pre-release on the same version, so an "
                      "affected release candidate is reported as unaffected. Pass "
                      "`{includePrerelease: true}` when matching advisories",
}


def _version_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> VulnCase:
    r = L["versions"][cid]
    prompt = f"Package `{p['pkg']}` ({ {'dpkg': 'Debian/Ubuntu', 'pep440': 'Python', 'npm': 'npm'}[p['scheme']] }). "
    if "available" in p:  # the answer picks from these, so the prompt must list them
        prompt += f"Published versions: {', '.join(f'`{v}`' for v in p['available'])}. "
    prompt += p["ask"]
    s = p["scheme"]
    if s == "dpkg":
        verdict = "**Fixed.**" if r["fixed"] else "**Not fixed.**"
        cmd = (f"`dpkg --compare-versions {p['installed']} ge {p.get('fixed_epoch', p['fixed'])}` "
               f"→ {'true' if r['fixed'] else 'false'}")
        extra = (f"; taken literally, `dpkg --compare-versions {p['installed']} ge {p['fixed']}` "
                 f"→ {'true' if r['literal'] else 'false'}" if "fixed_epoch" in p else "")
        a = f"{verdict} {cmd}{extra}. {VERSION_WHY[cid]}."
    elif s == "pep440":
        verdict = "**Affected.**" if r["in"] else "**Not affected.**"
        a = (f"{verdict} `Version(\"{p['installed']}\") in SpecifierSet(\"{p['spec']}\")` → "
             f"`{r['in']}` (Python's `packaging` library). {VERSION_WHY[cid]}.")
    elif "available" in p:
        best = r["max_satisfying"]
        ok = r["fix_reachable"]
        verdict = "**Yes.**" if ok else "**No.**"
        a = (f"{verdict} Of the published {', '.join(f'`{v}`' for v in p['available'])}, the "
             f"newest that satisfies `{p['range']}` is `{best}` (`semver.maxSatisfying`). "
             f"{VERSION_WHY[cid]}.")
    else:
        a = (f"**Not affected — wrongly.** `semver.satisfies('{p['installed']}', "
             f"'{p['range']}')` → `{r['default']}`; with `{{includePrerelease: true}}` → "
             f"`{r['include_prerelease']}`. {VERSION_WHY[cid]}.")
    return VulnCase(f"v3-vuln-ver-{cid}", "version", cid, prompt, a, {"result": r},
                    "advanced" if cid in ("dpkg-epoch", "npm-caret-zero", "npm-prerelease",
                                          "pep440-prerelease") else "intermediate")


# ----------------------------------------------------------------------------------
# 2. CVSS v3.1 arithmetic
# ----------------------------------------------------------------------------------

CVSS_PLAN: dict[str, dict[str, Any]] = {
    "scope-pr-low": {"vectors": ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                 "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"],
                     "ask": "Two analysts scored the same flaw; they differ only on Scope. "
                            "What does each vector score, and why the gap?"},
    "scope-pr-high": {"vectors": ["CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                                  "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H"],
                      "ask": "Same impacts, high privileges required, Scope Unchanged vs "
                             "Changed. Why is this gap even bigger?"},
    "local-vs-physical": {"vectors": ["CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                      "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
                          "ask": "A flaw reachable by a local process, vs one that needs "
                                 "hands on the hardware. Score both."},
    "user-interaction": {"vectors": ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"],
                         "ask": "How much does requiring a user's click change the score?"},
    "subscores": {"vectors": ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"],
                  "ask": "Work out the base score from the impact and exploitability "
                         "subscores."},
}

CVSS_WHY: dict[str, str] = {
    "scope-pr-low": "Scope Changed means the impact reaches beyond the vulnerable component's "
                    "own security authority. It switches the impact formula to a steeper one "
                    "and multiplies the sum by 1.08 (capped at 10) — so the same C/I/A scores "
                    "higher. Privileges Required is re-weighted too: PR:L counts 0.68 instead "
                    "of 0.62 when scope changes, so the exploitability part rises as well. "
                    "Agree on Scope before comparing scores",
    "scope-pr-high": "Besides the steeper impact formula, Privileges Required is weighted "
                     "differently when scope changes: PR:H is worth 0.27 with Scope Unchanged "
                     "but 0.50 with Scope Changed (PR:L: 0.62 vs 0.68). So the exploitability "
                     "part grows too",
    "local-vs-physical": "Attack Vector weights are N 0.85, A 0.62, L 0.55, P 0.2: needing "
                         "physical access cuts the exploitability subscore sharply even with "
                         "every impact at High",
    "user-interaction": "User Interaction Required weighs 0.62 instead of 0.85, lowering only "
                        "the exploitability part",
    "subscores": "With Scope Unchanged, base = Roundup(min(Impact + Exploitability, 10)), "
                 "where Roundup goes *up* to one decimal",
}


def _cvss_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> VulnCase:
    r = L["cvss"][cid]
    vecs = "\n".join(p["vectors"])
    prompt = f"```\n{vecs}\n```\n{p['ask']}"
    lines = [f"- `{x['vector'].split('/', 1)[1]}` → **{x['score']} ({x['severity']})** — impact "
             f"{x['impact']:.2f}, exploitability {x['exploitability']:.2f}" for x in r]
    a = "\n".join(lines) + f"\n\n{CVSS_WHY[cid]}."
    if cid == "user-interaction":
        req = next(x for x in r if "/UI:R/" in x["vector"])
        none = next(x for x in r if "/UI:N/" in x["vector"])
        same = req["severity"] == none["severity"]
        a += (f" Here it cuts exploitability from {none['exploitability']:.2f} to "
              f"{req['exploitability']:.2f} and the score from {none['score']} "
              f"({none['severity']}) to {req['score']} ({req['severity']})"
              + (" — the same severity band." if same else
                 " — down a severity band."))
    if cid == "subscores":
        x = r[0]
        a += (f" Here {x['impact']:.4f} + {x['exploitability']:.4f} = "
              f"{x['impact'] + x['exploitability']:.4f}, which rounds up to {x['score']}.")
    return VulnCase(f"v3-vuln-cvss-{cid}", "cvss", cid, prompt, a, {"scores": r},
                    "advanced" if cid in ("scope-pr-high", "subscores") else "intermediate")


# ----------------------------------------------------------------------------------
# 3. binary hardening (gcc + readelf)
# ----------------------------------------------------------------------------------

PROG_BUF = ('#include <stdio.h>\nint main(int c, char **v) {\n  char name[64];\n'
            '  snprintf(name, sizeof name, "%s", c > 1 ? v[1] : "guest");\n'
            '  printf("hello, %s\\n", name);\n  return 0;\n}\n')
PROG_PLAIN = ('#include <stdio.h>\nint main(int c, char **v) {\n  (void)v;\n'
              '  printf("%d\\n", c * 7);\n  return 0;\n}\n')

#: id -> source, gcc flags, question
ELF_PLAN: dict[str, dict[str, Any]] = {
    "default": {"src": "buf", "flags": ["-O2"],
                "ask": "Built with Ubuntu's gcc defaults (`gcc -O2`). Which protections does it "
                       "have?"},
    "disabled": {"src": "buf", "flags": ["-O0", "-fno-stack-protector", "-no-pie", "-z",
                                         "execstack", "-Wl,-z,norelro"],
                 "ask": "A vendor binary. Which protections are missing?"},
    "partial-relro": {"src": "buf", "flags": ["-O2", "-Wl,-z,relro,-z,lazy"],
                      "ask": "RELRO is present. Is it full RELRO?"},
    "no-canary-needed": {"src": "plain", "flags": ["-O2", "-fstack-protector-strong"],
                         "ask": "Built with `-fstack-protector-strong`, yet no "
                                "`__stack_chk_fail`. Was the flag ignored?"},
    "fortify-opt": {"src": "buf", "flags": ["-O0"], "compare": ["-O2"],
                    "ask": "The same source built twice, `-O0` and `-O2`, with Ubuntu's "
                           "default `_FORTIFY_SOURCE`. Why do the imports differ?"},
}


def _elf_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> VulnCase:
    r = L["elf"][cid]
    src = PROG_BUF if p["src"] == "buf" else PROG_PLAIN

    def block(x: dict[str, Any], label: str) -> str:
        return (f"$ gcc {' '.join(x['flags'])} -o {label} prog.c\n"
                f"$ readelf -h {label} | grep Type\n{x['type']}\n"
                f"$ readelf -lW {label} | grep -E 'GNU_STACK|GNU_RELRO'\n" + "\n".join(x["phdrs"])
                + f"\n$ readelf -dW {label} | grep FLAGS\n" + ("\n".join(x["flags_dyn"]) or "")
                + f"\n$ readelf --dyn-syms -W {label} | grep -oE '__[a-z_]+_(chk|fail)' | "
                  "sort -u\n" + ("\n".join(x["chk"]) or ""))

    shown = block(r["main"], "app")
    if "compare" in p:
        shown += "\n\n" + block(r["compare"], "app2")
    prompt = (f"`prog.c`:\n```c\n{src}```\n```\n{shown}\n```\n{p['ask']}")
    m = r["main"]
    facts = [f"PIE: **{'yes' if m['pie'] else 'no'}** (`{m['type'].split(':', 1)[1].strip()}`)",
             f"non-executable stack: **{'yes' if m['nx'] else 'no'}** (GNU_STACK "
             f"`{m['stack_flags']}`)",
             f"RELRO: **{m['relro']}**", f"stack canary: **{'yes' if m['canary'] else 'no'}**",
             f"FORTIFY: **{'yes' if m['fortify'] else 'no'}**"]
    head = ""
    if "compare" in p:
        head = f"For the `{' '.join(p['flags'])}` build (`app`):\n"
        facts.append(f"…and the `{' '.join(p['compare'])}` build (`app2`) has FORTIFY: "
                     f"**{'yes' if r['compare']['fortify'] else 'no'}**")
    a = head + "- " + "\n- ".join(facts) + "\n\n" + ELF_WHY[cid](r) + "."
    return VulnCase(f"v3-vuln-elf-{cid}", "hardening", cid, prompt, a,
                    {"main": m, "compare": r.get("compare")},
                    "advanced" if cid in ("no-canary-needed", "fortify-opt", "partial-relro")
                    else "intermediate")


ELF_WHY: dict[str, Any] = {
    "default": lambda r: ("Ubuntu's gcc turns these on by default: PIE (`DYN`, `PIE` in "
                          "FLAGS_1), a non-executable stack (`RW`), full RELRO (a GNU_RELRO "
                          "segment *and* `BIND_NOW`, so the GOT is read-only after start-up), "
                          "stack protector (`__stack_chk_fail`), and FORTIFY "
                          "(`printf` became `__printf_chk`)"),
    "disabled": lambda r: ("`EXEC` means a fixed load address (no PIE); `RWE` on GNU_STACK "
                           "makes the stack executable; there is no GNU_RELRO segment; and "
                           "neither `__stack_chk_fail` nor any `_chk` function is imported. "
                           "Each of these was switched off deliberately at build time — ask the "
                           "vendor for a hardened build"),
    "partial-relro": lambda r: ("No: there is a GNU_RELRO segment but no `BIND_NOW` / `NOW` "
                                "flag, so symbols are still resolved lazily and the part of the "
                                "GOT used for that stays writable — *partial* RELRO. Full "
                                "RELRO needs `-z now` as well"),
    "no-canary-needed": lambda r: ("No — the compiler only adds a canary to functions that "
                                   "need one (local arrays, address-taken locals), and this "
                                   "program has none, so `__stack_chk_fail` is never "
                                   "referenced. A missing canary symbol is evidence only for "
                                   "binaries that have buffers"),
    "fortify-opt": lambda r: ("`_FORTIFY_SOURCE` only takes effect when optimizing: at `-O0` "
                              "the program calls plain `printf`; at `-O2` gcc substitutes the "
                              "checking variant (`"
                              + "`, `".join(x for x in r['compare']['chk'] if x.endswith('_chk'))
                              + "`). gcc also skips calls it can prove safe — here "
                              "`snprintf(name, sizeof name, ...)` stays unchecked — so a missing "
                              "`_chk` import isn't proof either way; a debug build, though, "
                              "ships without FORTIFY"),
}


# ----------------------------------------------------------------------------------
# 4. effective sshd configuration (sshd -T)
# ----------------------------------------------------------------------------------

SSHD_PLAN: dict[str, dict[str, Any]] = {
    "first-wins": {"main": "PasswordAuthentication yes\nPermitRootLogin no\n# hardening, "
                           "added later:\nPasswordAuthentication no\n",
                   "contexts": [None], "keys": ["passwordauthentication"],
                   "ask": "Is password login disabled?"},
    "dropin-first": {"main": "Include {dropins}/*.conf\nPermitRootLogin no\n"
                             "PasswordAuthentication no\n",
                     "dropins": {"50-cloud-init.conf": "PasswordAuthentication yes\n"},
                     "contexts": [None], "keys": ["passwordauthentication"],
                     "ask": "The main file sets `PasswordAuthentication no`. Is password login "
                            "disabled?"},
    "match-scope": {"main": "PasswordAuthentication no\nPermitRootLogin no\n"
                            "Match Address 10.20.0.0/24\n    PasswordAuthentication yes\n"
                            "PermitRootLogin yes\n",
                    "contexts": ["10.20.0.5", "198.51.100.7"],
                    "keys": ["passwordauthentication", "permitrootlogin"],
                    "ask": "What applies to a client from 10.20.0.5, and from 198.51.100.7?"},
    "root-alias": {"main": "PasswordAuthentication no\nPermitRootLogin prohibit-password\n",
                   "contexts": [None], "keys": ["permitrootlogin"],
                   "ask": "An audit script greps `sshd -T` for `permitrootlogin no`. What does "
                          "it see, and can root log in?"},
}

SSHD_WHY: dict[str, str] = {
    "first-wins": "For most keywords sshd uses the *first* value it reads and ignores later "
                  "ones, so the `no` added at the bottom never takes effect. Put overrides "
                  "first, and verify with `sshd -T`, which prints the effective settings",
    "dropin-first": "The `Include` is the first line, so the drop-in's `yes` is read before "
                    "the main file's `no` — and the first value wins. Check every file in "
                    "`sshd_config.d`",
    "match-scope": "A `Match` block runs until the next `Match` or the end of the file — "
                   "indentation means nothing — so the unindented `PermitRootLogin yes` is "
                   "also part of the block. Clients from 10.20.0.0/24 get both settings; others "
                   "keep the global `no`. `sshd -T -C addr=...` shows the result per client",
    "root-alias": "`sshd -T` reports `prohibit-password` under its older name, "
                  "`without-password`: root may still log in with a key, just not a password. "
                  "Match on the values sshd actually prints",
}


def _sshd_case(cid: str, p: dict[str, Any], L: dict[str, Any], rng: random.Random) -> VulnCase:
    r = L["sshd"][cid]
    files = f"`/etc/ssh/sshd_config`:\n```\n{p['main'].replace('{dropins}', '/etc/ssh/sshd_config.d')}```\n"
    for name, body in p.get("dropins", {}).items():
        files += f"`/etc/ssh/sshd_config.d/{name}`:\n```\n{body}```\n"
    prompt = files + p["ask"]
    lines = []
    for ctx in p["contexts"]:
        res = r[str(ctx)]
        label = f"`sshd -T -C addr={ctx},...`" if ctx else "`sshd -T`"
        lines.append(f"- {label}: " + ", ".join(f"`{k} {res[k]}`" for k in p["keys"]))
    a = "\n".join(lines) + f"\n\n{SSHD_WHY[cid]}."
    return VulnCase(f"v3-vuln-sshd-{cid}", "sshd", cid, prompt, a, {"effective": r},
                    "advanced" if cid in ("match-scope", "dropin-first") else "intermediate")


# ----------------------------------------------------------------------------------

def generate(ledger: dict[str, Any]) -> list[VulnCase]:
    cases: list[VulnCase] = []
    for cid, p in VERSION_PLAN.items():
        cases.append(_version_case(cid, p, ledger, random.Random(f"vuln-ver-{cid}")))
    for cid, p in CVSS_PLAN.items():
        cases.append(_cvss_case(cid, p, ledger, random.Random(f"vuln-cvss-{cid}")))
    for cid, p in ELF_PLAN.items():
        cases.append(_elf_case(cid, p, ledger, random.Random(f"vuln-elf-{cid}")))
    for cid, p in SSHD_PLAN.items():
        cases.append(_sshd_case(cid, p, ledger, random.Random(f"vuln-sshd-{cid}")))
    return cases
