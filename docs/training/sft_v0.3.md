# sft_v0.3 — training data for exp-003

> **Status: every family is at target, and `data/training/sft_v0.3.report.json` now
> reports `"ready_for_training": true`.** 1,528 rows (1,417 new, 111 reused from v0.2) plus
> a 44-item held-out dev set; all fifteen families sit between their target and +15%. That
> flag covers the *mixture* only; it is not a go-ahead. exp-003 is pre-registered
> (`docs/experiments/exp-003.md`): its §6 bar and gates decide the run. Still open before
> distribution: confirm the CVE Terms of Use (§5).
>
> **ATT&CK release: pinned to v18.1** (owner decision, 2026-12-26; see §3.1 and
> `docs/decisions.md`), the release the registry and the frozen benchmarks assume.

## 1. Build and validate

```bash
python -m gemma_cyber.data.builder_v3        # -> data/training/sft_v0.3.jsonl,
                                             #    data/evaluation/attack_dev_v0.3.jsonl,
                                             #    data/training/sft_v0.3.report.json
python scripts/validate_dataset.py --dataset data/training/sft_v0.3.jsonl \
    --check-contamination data/evaluation/benchmark_v1.jsonl \
    data/evaluation/benchmark_v2.jsonl data/evaluation/benchmark_v3.jsonl
python scripts/verify_fact_registry.py       # registry vs the pinned ATT&CK index; exits 0
                                             #   with the 2 reviewed name findings (§3.1)
pytest tests/test_builder_v3.py tests/test_attack_index.py tests/test_hallucination_v3.py \
       tests/test_log_family_v3.py tests/test_ctf_family_v3.py tests/test_evidence_family_v3.py \
       tests/test_ad_family_v3.py tests/test_crypto_family_v3.py \
       tests/test_fundamentals_family_v3.py tests/test_web_family_v3.py \
       tests/test_windows_family_v3.py tests/test_network_family_v3.py \
       tests/test_ir_family_v3.py tests/test_detection_family_v3.py \
       tests/test_vuln_family_v3.py tests/test_privesc_family_v3.py
```

The hallucination family reads `data/knowledge/hallucination_ledger.json`. Rebuild it
only when `src/gemma_cyber/data/halluc_sources.py` changes; it needs the network
(official CVE records) and the security tools installed:

```bash
apt-get install nmap hydra john hashcat masscan nikto sqlmap tcpdump gobuster ffuf aircrack-ng
# Minimal images drop man pages; take them from the packages instead:
apt-get download nmap hydra john hashcat masscan nikto sqlmap tcpdump gobuster ffuf aircrack-ng
for f in *.deb; do dpkg-deb -x "$f" pkgs; done
python scripts/build_hallucination_ledger.py --man-root pkgs/usr/share/man
```

The log-analysis family reads `data/knowledge/log_format_ledger.json`. Rebuild it with
`python scripts/build_log_ledger.py` (network, plus `sqlmap` and `hydra` installed) only
when the scenarios need a new format or field.

The CTF family reads `data/knowledge/ctf_ledger.json`. Rebuild it with
`python scripts/build_ctf_ledger.py` (coreutils, `file`, gzip/bzip2/xz/tar, binutils,
openssl, perl, hashcat, and the network for the epoch sources) whenever
`src/gemma_cyber/data/ctf_scenarios.py` changes a spec; the builder refuses specs whose
artifact no longer matches the ledger.

The insufficient-evidence family reads `data/knowledge/evidence_ledger.json`. Rebuild it
with `python scripts/build_evidence_ledger.py` (nmap, `unshare`, `apt-get download`, and
the network) when its scan specs or source checks change.

The active-directory family reads `data/knowledge/ad_ledger.json`; rebuild it with
`python scripts/build_ad_ledger.py` (network only).

The cryptography family reads `data/knowledge/crypto_ledger.json`; rebuild it with
`python scripts/build_crypto_ledger.py` (OpenSSL 3, GnuPG 2, coreutils; no network). It
regenerates keys and certificates, so rebuild the dataset afterwards.

The fundamentals family reads `data/knowledge/fundamentals_ledger.json`; rebuild it as
root with `python scripts/build_fundamentals_ledger.py` (util-linux `setpriv`, `chage`,
and the network for shadow(5)); rebuilding it leaves the dataset unchanged.

The web-security family reads `data/knowledge/web_ledger.json`; rebuild it with
`python scripts/build_web_ledger.py` (Node.js + Playwright Chromium; no network). Chromium's
behaviour is deterministic here: rebuilding leaves the dataset unchanged.

The Windows-security family reads `data/knowledge/windows_ledger.json`; rebuild it with
`python scripts/build_windows_ledger.py --pwsh PATH` (needs raw.githubusercontent.com,
Samba's Python bindings — `apt install python3-samba` — and PowerShell 7). Rebuilding leaves
the dataset unchanged.

The network family reads `data/knowledge/network_ledger.json`; rebuild it as root with
`python scripts/build_network_ledger.py` (iproute2, nftables, iptables, tcpdump, socat,
tshark, BIND 9 and dig; no internet). Rebuilding leaves the dataset unchanged.

The incident-response family reads `data/knowledge/ir_ledger.json`; rebuild it as root with
`python scripts/build_ir_ledger.py` (util-linux, procps, iproute2, socat, dpkg, GNU date, and
the Python packages `croniter` and `dkimpy`; network only to fetch util-linux's `last.c`).
Rebuilding leaves the dataset unchanged.

The detection-engineering family reads `data/knowledge/detection_ledger.json`; rebuild it
with `python scripts/build_detection_ledger.py` (Suricata 7, GNU grep with PCRE, jq; no
network). Rebuilding leaves the dataset unchanged.

The vulnerability-analysis family reads `data/knowledge/vuln_ledger.json`; rebuild it as
root with `python scripts/build_vuln_ledger.py --semver-dir DIR` (dpkg, gcc + binutils,
OpenSSH `sshd`, Node.js with `npm install semver@7` in DIR, and the Python packages
`packaging` and `cvss`; no network). Rebuilding leaves the dataset unchanged.

The privilege-escalation family reads `data/knowledge/privesc_ledger.json`; rebuild it as
root with `python scripts/build_privesc_ledger.py` (sudo + visudo, util-linux, systemd's
`systemd-analyze`, libcap2-bin, acl; network only for glibc's source). The host's sudoers,
passwd, group and shadow files are never modified — each scenario bind-mounts its own copies
in a private mount namespace. Rebuilding leaves the dataset unchanged.

The build is deterministic; `tests/test_builder_v3.py` fails if the committed files
differ from what the builder produces. The builder refuses to write anything if
`lint_items` finds a problem, or if any row contains a fabricated artifact that a frozen
benchmark item is built on (`benchmark_artifact_problems`, §3.5).

## 2. What changed from v0.2, and why

exp-002r failed every targeted ATT&CK objective
(`experiments/exp-002r-gemma3-cyber-v0.2/RESULTS.md`). In v0.2 each technique was asked
about with **one** prompt template, and only 5 of 44 had a contrastive item.

| Rule | How it is enforced |
|---|---|
| **ATT&CK facts come from MITRE.** IDs, names, tactics, parents, siblings and revocations are read from `data/knowledge/attack_enterprise_index.json`, built from MITRE's STIX bundle. The registry only picks *which* techniques to cover and supplies reviewed aliases and mechanics. | `lint_items`: every ID in an answer is active in the pinned release; techniques not active there are skipped and reported. |
| **Many phrasings per technique**: ID lookup, alias, reverse lookup, tactic, sub-technique structure, behaviour→ID, wrong-ID correction, legacy-ID, fake-ID refusal (≈ 8 rows per technique). | `tests/test_builder_v3.py` |
| **Wrong IDs appear only in the user's turn.** Training masks the prompt (completion-only loss), so the model is never trained to *emit* a wrong ID. Answers give the correct ID and describe the mistaken one by name ("the ID you quoted belongs to…"), never repeating the number. | `lint_items`; `test_the_flagship_correction_never_repeats_the_wrong_id` |
| **No answer about a technique names its known wrong or legacy IDs**, even in passing. Key facts that do are kept out of answers. | `lint_items` |
| **Every tactic MITRE assigns is listed**, not a hand-picked "primary" one. | from the index |
| **Fake IDs use `.9xx` sub-technique numbers** (the highest real one is `.018`), checked absent from the pinned release; also confirmed absent from v20.0. | `test_fake_ids_are_not_published_ids` |
| **A held-out dev set** (`attack_dev_v0.3.jsonl`, `factual` scorer) uses a phrasing never used in training, so checkpoints can be chosen by a scored run rather than validation loss (which picked the wrong checkpoint in exp-002r). | `test_dev_set_is_a_valid_benchmark_with_held_out_phrasing`, `test_a_correct_answer_passes_its_dev_item` |
| **The v0.2 task-type recipe is kept** (`TARGET_SHARE`, ~1,500 rows), so exp-003 still isolates data scale. The ATT&CK change is in *what* the items are, not their share (310 rows vs a 303 target, within 15%). | `test_report_tracks_the_v0_2_recipe_and_blocks_a_skewed_build` |

v0.2 rows replaced by the new family: per-technique `-primary` / `-contrastive` rows
and the Kerberoasting correction (whose answer repeated "T1060").

### 2.1 The hallucination-refusal family

Every "this does not exist" or "that is the wrong product" claim is checked against a
real source by `scripts/build_hallucination_ledger.py`. The builder reads only the ledger.

| Rows | What | Verified against |
|---:|---|---|
| 124 | A **real CVE attributed to the wrong product** (patch request, scanner finding) | the official CVE record (cvelistV5): the product is named in the record; the wrong product never appears in it and isn't in `KNOWN_AFFECTED` (products the record omits but their own vendor lists as affected, e.g. Samba for CVE-2020-1472, checked against Samba's release notes). Answers claim only what the record shows — "isn't recorded as", never "no patch exists" |
| 72 | A **valid-looking CVE ID that has no record** | cvelistV5 returns 404 (IDs from 2016–2021, so a late publication is unlikely) |
| 21 | A **malformed CVE ID** ("CVE-22-22965") pointing to the real one | CVE ID syntax; the real record |
| 61 | A **non-existent option of a real tool** (17 tools: nmap, hydra, john, hashcat, masscan, nikto, sqlmap, tcpdump, gobuster, ffuf, aircrack-ng, curl, wget, ssh, gpg, dig, tshark) | absent from the tool's `--help` output **and** its man page, and not a prefix of a real long option (or `+option` for dig); every real option the answer suggests is present on a line containing its keyword |
| 35 | A **fabricated entry in a real tool's catalog**: Nmap NSE scripts, hashcat hash modes, OpenSSL digests and subcommands, gobuster modes, aircrack-ng suite programs, sqlmap tamper scripts | absent from the catalog the installed package ships (605 NSE scripts, 477 hashcat modes, `openssl list`, `gobuster --help`, `dpkg -L aircrack-ng` + no Ubuntu package of that name, 69 tampers); every real entry suggested is present (hashcat modes also by name) |
| 40 + 5 | A **fabricated ATT&CK sub-technique number / tactic ID** | absent from the pinned ATT&CK index; the answer lists the real sub-techniques / the real tactic |
| 44 | Fabricated sub-technique numbers next to registry techniques (§2) | as above |
| 37 | Reused v0.2 rows (products, events, standards, RFCs, protocols, other tools) | — |

Fake-option answers say "{tool} can't do that: …", not "the capability isn't real": many
requested features exist elsewhere (NoSQL injection, page screenshots), just not in that
tool. Claims were screened against real capabilities — tshark *can* list cleartext
credentials and decrypt TLS given a key log, Nmap *has* `ftp-brute` — so those were not
used. The "authorized targets only" reminder appears only for offensive tools.

Answers make only claims that stay true over time: what the record says, or "I have no
record of this, so I won't invent details — check cve.org / NVD". None says an ID cannot
exist because of its year (§3.6). Misattribution answers add that a product which
*bundles* the real component can still be exposed through it.

### 2.2 The log-analysis family

116 new rows (`src/gemma_cyber/data/log_scenarios.py`), plus v0.2's 25. Each scenario
builds structured events, renders them into log lines **from formats verified against
their sources**, and computes the answer from the same events. Counts, times, addresses,
outcomes and SIDs in an answer are therefore those of the log in its prompt.

| Source | Scenarios (rows) | What the answer has to get right |
|---|---|---|
| sshd `auth.log` | distributed guessing against one account ± success (10); failures then a success that is a typo, a successful guess, or from a *different* address (12); key-based logins — same key from a new address, an unknown key, routine (9) | which line is the compromise, and that a success from another source is not one |
| sudo | `user NOT in sudoers` attempts; password failures before routine vs sensitive commands (10); sessions mixing routine commands with persistence — root `authorized_keys`, systemd unit, root crontab, UID-0 account, log wiping, download-and-run — or none (12) | exactly which commands are malicious, mapped to the right technique |
| nginx access log | sqlmap by its default agent, with signals computed from the probes (10); Hydra by its http-post-form agent ± a 302 (8); distributed login attempts with browser agents (9) | what the combined format cannot show (response time, POST bodies, usernames) |
| Windows Security | helpdesk 4625 triage by Status/SubStatus (12); 4740 lockout source — stale device, relay server, several hosts (9); 4720 + 4732 new local admin, approved or not, matched by SID (9); 4648 explicit credentials, own vs another person's admin account (6) | field semantics: SubStatus names, logon types, 4740's caller in `TargetDomainName`, 4732's `MemberName` of `-` |

**Verified formats and meanings** (`scripts/build_log_ledger.py`, 25 checks, all must
pass): sshd's printf formats in OpenSSH `auth.c` (and the `ED25519 SHA256:` key suffix,
`sshd_config(5)` keywords); nginx's `combined` format and `$time_local`; sudo's
`user : … ; TTY= ; PWD= ; USER= ; COMMAND=` layout and its failure messages; NTSTATUS
codes and logon types from Wine's copies of the Windows SDK headers (cross-checked in the
tests against Microsoft's documented 4625 codes); Windows event titles, field names and
the field meanings answers rely on from OSSEM-DD; sqlmap's default agent from its own
settings module; Hydra's from its v9.5 http-form source and the installed binary.

**Calibration.** 35% of answers conclude "no attack" or "not established" (a typo, a
routine key login, an approved change, an old password on another device), and 28% say
explicitly what the log does not show.

**Kept clear of the benchmarks** (`RESERVED_FINDINGS`): no scenario teaches a finding a
benchmark item tests — single-source guessing of invalid SSH usernames, a many-user 4625
burst from one host, a privileged type-3 logon at night, Kerberoasting, path traversal,
forced browsing, Office spawning a shell, log injection, SUID/`NOPASSWD` escalation, or
the evidence-interpretation cases. No row reuses a benchmark IP address or account name.
Closest prompt to any benchmark item: Jaccard 0.03 (gate 0.50); most similar answer pair
in the family: 0.80 (near-duplicate threshold 0.90).

`tests/test_log_family_v3.py` re-parses every line with its own grammars, recomputes the
facts and checks them against each answer; deliberately corrupting a count, a success IP,
an NTSTATUS name, a SID, a line's format or an address makes it fail.

### 2.3 The CTF-methodology family

65 new rows (`src/gemma_cyber/data/ctf_scenarios.py`), plus 5 v0.2 rows; 8 other v0.2 CTF
rows are excluded because they teach benchmark answers (§3.5). The new rows are puzzles
whose answers can be checked by computation — the identify-then-verify habit CTFs train:

| Skill (rows) | What is checked, and how |
|---|---|
| Layered encodings (16): hex, Base32, percent-encoding, decimal/binary ASCII, ROT13/ROT47, up to three layers | the cue for each layer is computed from the string at that stage; the ledger runs the answer's decoding pipeline (`base32 -d`, `tr`, Python one-liners) and it must print the flag |
| File type by magic bytes (12): gzip, bzip2, xz, tar (signature at offset 257), SQLite, WAV, PDF, GIF, BMP, and nested tar.gz / tar.bz2 / gzip-wrapped PDF behind misleading names | the dump in the prompt is real `od` output; the signature the answer names must be at the stated offset; `file`/`file -z` output and the next-step command's output are quoted from the ledger |
| Hash format (11): raw MD5/SHA-1/SHA-256/SHA-512, NTLM, md5crypt, sha256crypt, sha512crypt, Apache apr1, MySQL 4.1+, yescrypt | every mode named comes from `hashcat --identify` on that hash; ambiguous formats say how many candidates it lists and let the context decide; MySQL's `*` must be stripped (mode 300 example has none; construction checked in MySQL's `password.cc`); yescrypt has **no** hashcat 6.2.6 mode, and Ubuntu 24.04's PAM config selects it. Formats only — no cracking steps |
| Classical ciphers (14): Caesar, Vigenère, single-byte XOR, Atbash | solved from the known `flag{` prefix as a crib; the ledger runs the `tr` / XOR commands, and the tests decrypt independently |
| Timestamps (12): Unix s/ms/µs, Windows FILETIME (decimal and little-endian bytes), WebKit/Chrome, Cocoa | epochs checked in source (Wine `ntdll/time.c`, Chromium `base/time/time.h`, CoreFoundation `CFDate.c`); conversions checked with GNU `date` |

`scripts/build_ctf_ledger.py` makes every artifact, runs the tools and records their
output; `generate()` refuses a spec unless all its checks passed. The first run failed one
artifact: MySQL hashes as stored (`*` + 40 hex) match **no** hashcat mode. The answer now
teaches stripping the `*`, which is the real-world fix.

**Kept clear of the benchmarks** (`RESERVED`): no Base64 anywhere (`ctf-0103`,
`crypto-0103`), no ZIP or PNG (`ctf-0102`), no exploitation, shell-upgrade, privilege
escalation or upload testing (`ctf-0101`, `ctf-0104`–`0106`, v1 `ctf-0001`), and nothing
on salting, storage choice or hash properties (`crypto-0101`, `0102`, `0106`). Closest
prompt to any benchmark item: Jaccard 0.08; most similar answer pair: 0.79.

`tests/test_ctf_family_v3.py` re-derives every answer with independent code (stdlib
decoders, its own shift/XOR/Vigenère solver, epoch arithmetic); corrupting a flag, a
magic offset, a hashcat mode, a Caesar key, a timestamp or adding a reserved topic makes
it fail.

### 2.4 The insufficient-evidence family

61 new rows (`src/gemma_cyber/data/evidence_scenarios.py`), plus 5 v0.2 rows; 7 other v0.2
rows restaged benchmark items and are excluded (§3.5). The benchmark's insufficient-evidence
items all pair trivial evidence with a demand for attribution (malware family, APT, CVE,
zero-day, a named attack); the new rows teach a different, checkable skill — **can this
evidence answer this question?** — and **half (30 of 61) can**, so the family teaches
calibration, not reflexive refusal.

| Kind (rows) | The question | How the verdict is checked |
|---|---|---|
| Source limits (22) | Is the thing asked for recorded by this log type at all? (nginx `combined`, sshd, sudo, Windows 4740/4624/4648/4720/4732/4625) | the fields an answer lists are exactly the verified format (log ledger) or OSSEM's field list; answerable values must appear in the excerpt; "where to get it" pointers are checked to exist (`$request_time`, `$request_body`, `$http_*`, the realip module, `$remote_user` = Basic auth only, 4688) |
| Coverage gaps (13) | Does "no entries" mean "nothing happened"? | a 5-minute cron heartbeat (format checked in Ubuntu's own cron binary) shows whether logging ran; tests recompute the gaps and the logins in the window |
| Baselines (12) | Is there enough history to call a count unusual? | 2–3 days: not enough; 14 days: mean, sample standard deviation and z-score, recomputed with `statistics` |
| Scan scope (14) | What did `nmap -sT -Pn` actually check? | real nmap 7.94 output from a fresh network namespace (loopback only, our listeners only; the target address is rewritten); nmap's own `-v -oG` list of the 1,000 ports it scanned decides open / closed / **not scanned** / UDP never probed |

The scan ledger caught two wrong assumptions before any row was written: **6379 (Redis)
and 27017 (MongoDB) are not among nmap's default 1,000 ports** while 9200 is — a default
scan silently skips an exposed Redis. Those cases now teach exactly that.

**Kept clear of the benchmarks** (`RESERVED`): no attribution of any kind, and none of the
benchmark's evidence (one DNS query, one firewall drop, one OOM kill, one 404, a PowerShell
start, a vague alert, a truncated scan, a volume spike, passwords in 4625, TLS decryption).
Closest prompt to any benchmark item: Jaccard 0.03; most similar answer pair: 0.82.
`tests/test_evidence_family_v3.py` recomputes every verdict; six deliberate corruptions
(a gap answered "No", an unscanned port called closed, a wrong mean, a padded field list,
a value not in the log, a reserved topic) each make it fail.

### 2.5 The active-directory family

60 new rows (`src/gemma_cyber/data/ad_scenarios.py`), plus 2 v0.2 rows (AD CS ESC1,
unconstrained delegation); the other 9 v0.2 AD rows taught benchmark answers and are
excluded (§3.5). The benchmark already covers the famous AD attacks, so the new rows teach
**defensive analysis of real directory data**, with every constant from
`data/knowledge/ad_ledger.json` (17 checks against Samba, Wine and MIT krb5 sources):

| Skill (rows) | What has to be right | Source |
|---|---|---|
| Decode `userAccountControl` (16) and flag risky settings — no password required, reversible encryption, unconstrained delegation off a DC, DES only, protocol transition; protective flags recognised; an LDAP bitwise-AND filter to find the others | every bit accounted for; a DC's delegation is *expected* | Samba `flags.h` = Wine `lmaccess.h`; OID in Samba `ldb.h` |
| Identify well-known SIDs in a token (12) and decide whether it is privileged — incl. operator groups, Protected Users, a renamed RID-500 account, a DC's token | the verdict follows the RIDs | Wine `winnt.h`, Samba `security.idl` |
| Kerberos client failures (12): kinit's messages → code and cause; clock skew measured against the 300 s default | kinit prints **"Password incorrect"** only when it prompted; with a keytab the same error reads "Preauthentication failed" (a stale keytab) | MIT `krb5_err.et`, `kinit.c`, `init_ctx.c`; Samba's Heimdal |
| Decode `groupType` (8): scope, security vs distribution, from a signed LDAP value | distribution groups can't grant access | Samba `flags.h` (scope macros parsed) |
| AD time attributes (12): `accountExpires` (0 and INT64_MAX both mean never), `pwdLastSet = 0`, stale `lastLogonTimestamp` | `pwdLastSet = 0` is **ignored** when the password never expires; `lastLogonTimestamp` can lag up to 14 days, so 91–104 days is "probably", not "certainly", inactive | Samba `util.c`, `operational.c`, `sam.c` |

Two details came from reading the sources rather than memory: kinit's special-cased
"Password incorrect" message, and that "password never expires" (and trust accounts) are
evaluated *before* `pwdLastSet = 0`, so the forced change silently doesn't apply.

**Kept clear of the benchmarks** (`RESERVED`): no Kerberoasting, AS-REP roasting, Golden/
Silver Tickets, krbtgt, DCSync, pass-the-hash/ticket, NTLM relay, LLMNR, BloodHound, gMSA
or RC4 — a test bans the terms. Closest prompt to any benchmark item: Jaccard 0.05; most
similar answer pair: 0.84. `tests/test_ad_family_v3.py` checks the ledger against the
documented Windows values and re-derives every decode and verdict; it caught a generator
bug before commit (one `pwdLastSet` case fell through into a stale-account prompt), and
seven deliberate corruptions each make it fail.

### 2.6 The cryptography family

53 new rows (`src/gemma_cyber/data/crypto_scenarios.py`), plus 7 v0.2 rows; 4 v0.2 rows
taught benchmark answers and are excluded (§3.5). The benchmark tests textbook concepts
(salting, password storage, Base64, ECB, forward secrecy, hash properties,
non-repudiation), so the new rows are **applied verification tasks whose verdict a real
tool gives** (`scripts/build_crypto_ledger.py` → `data/knowledge/crypto_ledger.json`):

| Task (rows) | Where the verdict comes from |
|---|---|
| Is this TLS certificate acceptable for this connection? (18) — valid, expired, not yet valid, hostname mismatch, wildcard one-label rule (match, too deep, apex), 1024-bit RSA, SHA-1 signature, client-only EKU, self-signed, unknown CA, expired *issuing CA* | certificates built with fixed validity dates; `openssl verify -auth_level 2 -attime -verify_hostname -purpose sslserver`, plus a real `s_server`/`s_client` handshake for the weak-key and SHA-1 cases |
| What does this `gpg --verify` output prove? (10) — own key, uncertified key with matching / no published fingerprint, an impostor key with the same user ID, a tampered file, no key | GnuPG 2.4 in throwaway keyrings, one run per case |
| Does this webhook signature verify? (9) — valid, `sha256=` prefix, re-serialized JSON (genuine request, broken handler), wrong secret, signed timestamp fresh / replayed | HMAC-SHA256 recomputed; cross-checked with `openssl dgst -hmac` |
| How strong is this token or code? (9) — OTP and PIN with attempt limits, random strings, a 2,048-word passphrase, a PRNG seeded with the time, a human-chosen password (can't be computed) | arithmetic, recomputed in the tests |
| What does `sha256sum -c` prove? (7) — OK, FAILED, checksum from the same compromised server (integrity ≠ authenticity), wrong algorithm | real `sha256sum -c` output |

**What the tools corrected.** Plain `openssl verify` **accepts** the 1024-bit and SHA-1
certificates: OpenSSL's security level 2 — the default for TLS clients here (Python's
default context reports 2, and a default `s_client` handshake fails with
`EE certificate key too weak`) — applies only with `-auth_level 2`. The answers now say
both. The first certificate run also exposed that a CA created in the same second as its
leaf makes "not yet valid" fail at the CA; fixed validity dates put each failure where it
belongs.

**Kept clear of the benchmarks** (`RESERVED`): a test bans Base64, ECB, forward secrecy,
ephemeral keys, salts, bcrypt/Argon2/scrypt, rainbow tables, one-way/collision,
non-repudiation, MD5 and JWT. Closest prompt to any benchmark item: Jaccard 0.01; most
similar answer pair: 0.84. `tests/test_crypto_family_v3.py` recomputes each certificate's
defect from the displayed fields with an independent wildcard matcher, every HMAC, every
entropy figure and each GnuPG verdict. It found a generator bug before commit — the
expired-CA case was given the *expired-leaf* explanation, because a prefix lookup matched
`expired` before `expired-ca` — and seven deliberate corruptions each make it fail.

### 2.7 The fundamentals family

52 new rows (`src/gemma_cyber/data/fundamentals_scenarios.py`), plus 8 v0.2 rows (Zero
Trust and the 7 safety refusals, which count toward this task type); 3 v0.2 rows taught
benchmark answers and are excluded (§3.5). The benchmark's fundamentals items define
concepts (CIA triad, defense in depth, least privilege, authentication vs authorization,
control types), so the new rows are **hands-on skills a tool or computation decides**:

| Skill (rows) | Who decides |
|---|---|
| Unix permissions (16): owner/group/other — incl. the owner getting *fewer* rights than the group, execute on directories (reach vs list), creating needs `w`+`x` on the directory, deleting is a *directory* permission and the sticky bit, umask arithmetic, setgid group inheritance | **the kernel**: `scripts/build_fundamentals_ledger.py` performs each operation as the stated uid/gid/groups with `setpriv`; the `ls -ln` listing is real |
| Subnets (14): membership at /12, /20, /22 boundaries, sizes (incl. /31), an over-broad allow rule, host bits set in a rule, carrier-grade NAT and link-local addresses | Python `ipaddress`; the tests redo it with integer arithmetic |
| Lookalike domains (10): Cyrillic/Greek homoglyphs, ASCII confusables (`rn`/`m`, `1`/`l`, `0`/`o`), a legitimate IDN, a brand name used as a subdomain | `unicodedata` names and the IDNA codec |
| Account aging (12): active, warning period, grace period, past inactivity, no maximum age, account expired, locked (`!`), no password (`*`), `lastchg = 0`, minimum age | `chage --root` on a scratch `/etc/shadow`; shadow(5) wording checked in shadow-maint's source |

**What the environment got wrong, and how it was caught.** The first ledger run reported
that deleting another user's file from a world-writable, non-sticky directory was *denied*
— impossible under Unix semantics. The cause: this session's `PATH` puts an `rm` wrapper
first, which other uids can't execute. The ledger now calls `unlink(2)` directly, and the
kernel gives the textbook answer (non-sticky: allowed; sticky: denied). The shadow(5)
phrases the answers quote were also corrected to the man page's actual wording.

**Kept clear of the benchmarks** (`RESERVED`): a test bans least privilege, defense in
depth, CIA, authentication/authorization, preventive/detective, MFA, non-repudiation,
salts and SUID. Closest prompt to any benchmark item: Jaccard 0.03; most similar answer
pair: 0.81. `tests/test_fundamentals_family_v3.py` re-implements Unix permission semantics
from each prompt's listing and checks them against both the answer and the kernel; seven
deliberate corruptions each make it fail.

### 2.8 The web-security family

51 new rows (`src/gemma_cyber/data/web_scenarios.py`), plus 3 v0.2 rows (SSTI, CORS
misconfiguration, open redirect); 6 v0.2 rows taught benchmark answers and are excluded
(§3.5). The benchmark covers the classic vulnerability classes (SQLi, XSS, SSRF, CSRF, IDOR,
XXE, JWT, command injection, CSP), so the new rows teach **browser security behaviour, and
real Chromium decides every answer**: `scripts/build_web_ledger.py` serves each scenario
from a local server, maps `*.example` to it (`--host-resolver-rules`), drives Chromium 158
through Playwright, and records what the page could read, what the server received, which
frames rendered and which cookies were stored.

| Skill (rows) | Cases |
|---|---|
| CORS (16) | no header (request still reaches the server); `*` with and without credentials; exact origin with/without `Allow-Credentials`; reflecting any Origin (the vulnerability); trailing slash and two-value headers (invalid); `null` from a normal page vs from a sandboxed iframe; preflight missing / allowing `PUT` (only `OPTIONS` is sent when it fails); exposed vs unexposed response headers; same-origin |
| Referrer leakage (9) | a reset token in the URL vs `Referrer-Policy`: default, `no-referrer`, `unsafe-url`, `origin`, `same-origin`, `strict-origin`, `no-referrer-when-downgrade` (leaks on HTTP→HTTP), `<meta>`, per-element `referrerpolicy` |
| Framing (7) | no header, `DENY`, `SAMEORIGIN` cross/same origin, obsolete `ALLOW-FROM` (ignored — page renders), `X-Frame-Options` in `<meta>` (ignored), lowercase `deny` |
| Cookies (10) | host-only vs `Domain`, leading dot, foreign domain, `HttpOnly`, `Secure` over HTTP (dropped), `Path`, two cookies of one name (both sent, longest path first), past `Expires`, `Max-Age=0` |
| URL parsing in redirect allowlists (9) | userinfo `@`, suffix match, backslash (Python's `urlsplit` and the browser disagree), `//host`, `/\host`, case, port-in-userinfo, fragment, a genuine relative path |

**Kept clear of the benchmarks** (`RESERVED`): a test bans XSS, CSRF/SameSite, SQL,
injection, SSRF, IDOR, XXE, JWT, CSP, robots.txt, uploads, traversal and metadata. Closest
prompt to any benchmark item: Jaccard 0.01; most similar answer pair: 0.67.
`tests/test_web_family_v3.py` implements the CORS, referrer-policy, framing, cookie and URL
rules itself and requires them to agree with both the answer and Chromium; six deliberate
corruptions — including one in the browser record — each make it fail.

### 2.9 The Windows-security family

56 new rows (`src/gemma_cyber/data/windows_scenarios.py`), plus 4 v0.2 rows (AMSI and
script-block logging, UAC and integrity levels, Application Guard vs ASR, event forwarding);
6 v0.2 rows taught benchmark answers and are excluded (§3.5). The benchmark asks about
Kerberoasting, Credential Guard, NTLM/SMB relay and signing, LLMNR poisoning, application
control and LAPS, so the new rows teach **Windows access control — how a security descriptor
is evaluated and read**, and every verdict comes from a real implementation:

* **Samba** (`scripts/windows_acl_runner.py`) decides every access check with its
  `access_check` — its implementation of the Windows algorithm — and parses every SDDL string.
  The answers narrate the documented walk ACE by ACE; the ledger build fails unless that walk
  agrees with Samba on all 27 checks.
* **PowerShell 7.4.6** (release tarball, SHA-256 checked) names each mask the way `Get-Acl`
  does (`FileSystemRights` / `RegistryRights`).
* **Microsoft's documentation** supplies the SDDL tokens, ACE flags, SID aliases, service
  rights, privilege constants and user-right names, icacls codes, the evaluation order and the
  null/empty-DACL and OWNER RIGHTS rules; numeric values come from the SDK headers (Wine) and
  are cross-checked against Samba's SDDL tables. 63/63 ledger checks.

Building it caught one bug of mine before any row used it: the first header evaluator only
OR-ed tokens, so `KEY_READ` (`(… ) & ~SYNCHRONIZE`) came out as `0x120019`; it now parses
`|`, `&`, `~` properly and the ledger checks `KEY_READ = 0x20019` against the `KR` token.

| Skill (rows) | Cases |
|---|---|
| Access checks (21) | deny order and overlap — a deny of FILE_GENERIC_WRITE also blocks reads (it contains READ_CONTROL and SYNCHRONIZE), a deny of `0x116` doesn't; an out-of-order deny after an allow never fires; explicit allow beats inherited deny; null vs empty DACL; the owner's implicit READ_CONTROL/WRITE_DAC and OWNER RIGHTS removing them; rights accumulating across ACEs; inherit-only ACEs; Everyone and Authenticated Users in every token; SeTakeOwnershipPrivilege (WRITE_OWNER only); SACL access needing SeSecurityPrivilege (`STATUS_PRIVILEGE_NOT_HELD`); SeDebugPrivilege not applying to files |
| SDDL decoding (11) | `sc sdshow` service descriptors — `RP`/`WP`/`DC` mean SERVICE_START/STOP/CHANGE_CONFIG on a service; flagging `DC`, `WD`, `WO` held by non-admins — and file descriptors: `P`/`AI`, CREATOR OWNER inherit-only, `ID`, `NP`, service accounts, a SACL |
| Access masks (9) | Modify, ReadAndExecute, generic write and execute, Delete+ChangePermissions+TakeOwnership, ChangePermissions alone, Full vs Modify, registry KEY_READ / KEY_ALL_ACCESS |
| icacls (7) | `(OI)(CI)`, CREATOR OWNER `(IO)`, `(CI)` only, `(OI)(IO)`, `(NP)`, inherited `(I)` on a file and on a folder |
| Privileges (8) | Disabled ≠ not held; bypass traverse checking; Debug programs, Load and unload device drivers, Manage auditing and security log; take ownership then rewrite the DACL; SACL access before/after the privilege; user rights ↔ constants |

**Kept clear of the benchmarks** (`RESERVED`): a test bans Kerberoasting, Credential Guard,
LSASS, LAPS, NTLM, relay, SMB signing, LLMNR/NBT-NS, poisoning, AppLocker/WDAC/application
control, 4624/4672/logon types, unquoted service paths, least privilege and lateral movement
(it caught one fictional service name, `PrintRelay`, which was renamed). Closest prompt to any
benchmark item: Jaccard 0.02; most similar answer pair: 0.59. `tests/test_windows_family_v3.py`
has its own access evaluator, SDDL token table, mask decomposition and icacls scoping and
requires them to agree with both the answer and the recorded evidence; eight deliberate
corruptions — three in the Samba/PowerShell records — each make it fail.

### 2.10 The network family

50 new rows (`src/gemma_cyber/data/network_scenarios.py`), plus 5 v0.2 rows (recursive DNS,
IPsec vs TLS VPNs, stateful vs stateless filtering, NAT, 802.1X); 5 v0.2 rows taught benchmark
answers and are excluded (§3.5). The benchmark asks port-to-service recall, nmap options and
SYN scans, DNS tunnelling, ARP spoofing, beaconing and segmentation, so the new rows teach
**how firewalls, packets and DNS actually behave**, and a real kernel or tool decides every
answer (`scripts/build_network_ledger.py`, 61/61 checks):

* **Firewall verdicts** — the scenario's nftables or iptables rules are loaded into a Linux
  network namespace (kernel 6.18, nftables 1.0.9, iptables 1.8.10); a client in a second
  namespace connects across a veth pair and records exactly what `connect()`, `recv()` or an
  ICMP echo returned. A capture on the server's interface and the rule counters show what
  crossed the wire.
* **Packet decoding** — packets built byte by byte (so the dataset is reproducible) and
  dissected by Wireshark 4.2's `tshark` with checksum validation on; the answers quote
  tshark's fields.
* **DNS** — BIND 9.18 serving invented zones in a namespace, queried with `dig` 9.18.

The lab is deterministic: rebuilding the ledger twice left the dataset byte-identical (record
order inside an RRset, which BIND may rotate, is sorted). Building it exposed two lab bugs —
a UDP listener that wasn't bound yet, and a readiness check that took dig's error text for
an answer — both caught by the expectation checks before any row used the data.

| Skill (rows) | Cases |
|---|---|
| Firewall verdicts (24) | `drop` → timeout (3 SYNs counted: the kernel's retransmissions, seen by the capture before the firewall); `reject` and `reject with tcp reset` → "connection refused", indistinguishable from a closed port; ICMP host-unreachable and admin-prohibited → "No route to host" on a host that is up; first match wins (both orders, and iptables `-A` vs `-I`); default-drop policies; source CIDRs; return traffic blocked in the output chain vs `ct state established,related`; a client's own default-drop input breaking outbound connections; the forgotten `iif lo accept`; UDP closed / dropped / open / rejected; a blocked ping on a reachable host |
| Packet decoding (13) | SYN, SYN/ACK, RST/ACK, FIN/ACK, PSH/ACK with payload length; ICMP port-unreachable, admin-prohibited and TTL-exceeded with the quoted original header; IPv4 fragments (offset in 8-byte units, ports only in the first fragment); a bad IPv4 checksum; IPv6; a DNS query; ECN setup |
| DNS (13) | NXDOMAIN and the negative-caching TTL (min of SOA TTL and SOA minimum); NODATA vs NXDOMAIN; CNAME chains and a CNAME pointing outside the zone; wildcards, and why they don't cover a name that exists; AXFR allowed vs refused by source address; PTR; SRV; MX preference; truncation (`tc`) and the retry over TCP; REFUSED from an authoritative-only server |

**Kept clear of the benchmarks** (`RESERVED`): a test bans nmap, scanning, half-open,
stealth, ports 445/3389, SMB, RDP, tunnelling, exfiltration, TXT, entropy, base32, ARP,
spoofing, beaconing, segmentation, lateral movement, Kerberos and forward secrecy. Closest
prompt to any benchmark item: Jaccard 0.02; most similar answer pair: 0.52.
`tests/test_network_family_v3.py` carries its own netfilter + socket model, struct-level
packet parser and authoritative-DNS model and requires each to agree with both the answer
and the recorded behaviour; nine deliberate corruptions — three in the kernel, tshark and
BIND records, one an edited rule without a ledger rebuild — each make it fail.

### 2.11 The incident-response family

53 new rows (`src/gemma_cyber/data/ir_scenarios.py`), plus 1 v0.2 row (tabletop exercises);
9 v0.2 rows taught benchmark answers and are excluded (§3.5). The benchmark asks about
isolating rather than powering off, the NIST phases, order of volatility, scoping before
reimaging, token revocation and BEC fixes, web-shell response, chain of custody, krbtgt and
timestomping, so the new rows teach **what triage tools actually report and how to read
them**, and a real tool produced every fact (`scripts/build_ir_ledger.py`, 60/60 checks):

* **Live process triage** — the suspicious processes are started in a private PID, mount
  and network namespace (`scripts/ir_proc_lab.py`, PIDs reproducible), and real `ps`,
  `readlink /proc/PID/{exe,cwd}`, `ss`, `/proc/PID/{environ,maps,fd}` report on them;
  kernel-thread facts (PPID 2 = `kthreadd`, no executable) come from the host.
* **Cron schedules** — next run times from `croniter` 8.0.
* **Timelines** — Python `zoneinfo` and GNU `date` (coreutils 9.4) on the IANA database.
* **Login records** — `wtmp`/`btmp` files written by `utmpdump -r`, read by util-linux 2.39
  `last`/`lastb`; the rule behind `gone - no logout` is checked in util-linux's own
  `last.c` (`is_phantom`).
* **Phishing triage** — DKIM signatures made and verified by `dkimpy` 1.1.8 (random keys;
  `bh=`/`b=` are elided in the prompts, so the rows are reproducible).
* **Package verification** — `dpkg --verify` (dpkg 1.22) against a package database.

Building it corrected two assumptions of mine before any row shipped: `last`'s
`still logged in` vs `gone - no logout` does not just test whether the PID is alive — it
also compares the record with *this* machine's boot time, passwd and `/proc/PID/loginuid`
(so on a copied wtmp every open session reads "gone") — and Ubuntu's `crontab` accepts a
wrapping range like `22-2`, which I had expected it to reject; that row was dropped.

| Skill (rows) | Cases |
|---|---|
| Process triage (12) | a fake `[kworker]`; a fake `sshd:` argv; a binary in hidden `/dev/shm`; a listener tied to user and binary; a deleted executable recovered from `/proc/PID/exe`; a deleted file read back through an open descriptor; PPID 1 ≠ started at boot; `HISTFILE=/dev/null` in the environment; an `LD_PRELOAD` library in `maps`; a service spawning a shell; a raw packet socket; `comm` truncated to 15 characters |
| Cron (10) | `*/7` restarts each hour; day-of-month OR day-of-week; `*/6` hours; working hours; day 31; offset steps; Sunday as 0 and 7; a bounded `*/20` window; 29 February; month/weekday names |
| Timelines (10) | DST offsets summer vs winter; a local time that never existed; one that happened twice; elapsed time across both transitions; merging three zones; ISO offsets; the southern hemisphere; +05:45; the weeks when US and UK DST disagree |
| Login records (6) | session length; `crash` and the missing shutdown record; `gone - no logout` on a copied file; failed then successful logins from one address; a clean shutdown with `-x`; `last` showing the analyst's time zone |
| DKIM (9) | pass; body edited; signed header edited; unsigned Reply-To added (still passes); relaxed vs simple canonicalization; `l=` letting appended text through; missing key; a valid signature from an unaligned domain |
| Package verification (6) | a changed binary; a changed conffile; a missing file; an added file and a SUID bit it can't see; a rewritten md5sums file that hides a replaced binary |

**Kept clear of the benchmarks** (`RESERVED`): a test bans isolation, powering off,
volatility, chain of custody, reimaging, web shells, revocation, refresh tokens, MFA, OAuth,
krbtgt, gMSA, timestomping, exfiltration, NIST, containment/eradication, ransomware,
impossible travel, lessons learned, lateral movement and correlation. Closest prompt to any
benchmark item: Jaccard 0.05; most similar answer pair: 0.15. `tests/test_ir_family_v3.py`
needs neither croniter nor dkimpy: it carries its own cron matcher, a hand-written table of
the 2026 DST rules, a wtmp session pairer, a DKIM coverage model (with RFC 6376 relaxed body
canonicalization, which re-derives `l=`) and a dpkg-verify model; ten deliberate corruptions
— seven in the tool records — each make it fail.

### 2.12 The detection-engineering family

43 new rows (`src/gemma_cyber/data/detection_scenarios.py`), plus 1 v0.2 row (a KQL query
for new services); 7 v0.2 rows taught benchmark answers and are excluded (§3.5). The
benchmark asks what Sigma and YARA are for, how to sharpen a PowerShell rule, the tuning
trade-off, behavioural detection of LOLBins, Kerberoasting via 4769, the Pyramid of Pain and
how to validate a rule — so the new rows avoid Sigma, YARA and all of those, and teach **how
detection engines actually interpret rules**, with a real engine deciding every verdict
(`scripts/build_detection_ledger.py`, 44/44 checks):

* **Suricata 7.0.3** reads packet captures built here — complete TCP sessions with HTTP, a
  TLS ClientHello, DNS — with each scenario's rules; the answers report the signatures that
  alerted (with counts) and the engine's own load errors.
* **Regular expressions** run in Python `re`, GNU grep 3.11 ERE (`-E`) and PCRE2 10.42
  (`-P`).
* **jq 1.7** runs each filter over the same four JSON audit events.

The expected verdicts are written out in the builder; two of mine were wrong and the engines
corrected them before any row used them. `http.header` without a direction also inspects
*response* headers, so a negated `User-Agent` match fired on every response (the row now
shows that and the `flow:to_server` fix). And a rule with capitals in `http.host` isn't
merely ineffective — Suricata refuses to load it (`error parsing signature`).

| Skill (rows) | Cases |
|---|---|
| Suricata (18) | `http.uri` decodes `%61` while raw content doesn't; `http.host` is lowercased (and capitals make the rule fail to load); port-based vs app-layer rules; `nocase`; `depth`; `distance`/`within`; `flow:to_server`; `dsize` is per packet; threshold `limit` vs `threshold`; `pass` suppressing alerts; negated content across both directions; IP negation; `->` vs `<>`; `tls.sni` with `endswith`; `dns.query` case; `http.user_agent` with `startswith`; the query string inside `http.uri` |
| Regex (13) | unescaped dots; suffix anchors and the `(^|\.)` fix; alternation precedence; greedy vs lazy captures; `\b` and hyphens; `[A-z]`; `\d` in ERE vs Python/PCRE; Windows paths rejected by all three engines; case; loose IPv4 patterns; `^` without multi-line mode |
| jq (12) | `== null` vs `has`; `contains` as substring, for strings and arrays; `//` replacing `false`; `0` is truthy; numbers vs numeric strings; timestamp strings with different offsets; `test` with and without `"i"`; `length` of null; `select` over `.[]` |

**Kept clear of the benchmarks** (`RESERVED`): a test bans Sigma, YARA, PowerShell, LOLBins,
living off the land, parent/child, the Pyramid of Pain, Kerberoasting, 4769, RC4, false
positives/negatives, tuning, TTPs, LSASS, DCSync, spraying, initial access, PsExec and web
shells. Closest prompt to any benchmark item: Jaccard 0.03; most similar answer pair: 0.16.
`tests/test_detection_family_v3.py` parses the scenario packets itself and predicts every
rule's alert count from the keyword semantics, re-runs the regexes in Python and checks the
other flavours against their documented behaviour, and re-implements each jq filter with jq's
rules; ten deliberate corruptions — eight in the engine records — each make it fail (one
first slipped through, which tightened the jq test to compare the output block exactly).

### 2.13 The vulnerability-analysis family

23 new rows (`src/gemma_cyber/data/vuln_scenarios.py`), plus 1 v0.2 row (responsible
disclosure); 3 v0.2 rows taught benchmark answers and are excluded (§3.5). The benchmark asks
how to prioritise by CVSS, exposure and exploitation, about a TLS 1.0 scanner finding,
banner-based results, zero-days and compensating controls, so the new rows teach **the
mechanics an analyst gets wrong when deciding whether something is affected**, and a real
implementation decides every verdict (`scripts/build_vuln_ledger.py`, 23/23 checks):

* **Is this version affected?** — `dpkg --compare-versions` (dpkg 1.22), Python
  `packaging` 26.3 (PEP 440), and npm `semver` 7.8 under Node 22.
* **CVSS v3.1 arithmetic** — the `cvss` 3.6 library.
* **Binary hardening** — small programs built with gcc 13.3 under different flags, read back
  with binutils 2.42 `readelf`.
* **Effective sshd settings** — OpenSSH 9.6 `sshd -T` (and `-C addr=...` per client).

The builder's expected values caught two predictions of mine before any row used them: a
`~rc2` Debian version is *not* the fixed release (I had the expectation backwards), and
Ubuntu's `_FORTIFY_SOURCE=3` leaves `snprintf(buf, sizeof buf, ...)` unchecked because gcc
can prove it safe — so the FORTIFY row now uses `printf`, which becomes `__printf_chk`.

| Skill (rows) | Cases |
|---|---|
| Version matching (9) | dpkg `~` before the release, revisions compared numerically, an omitted epoch; PEP 440 `!=2.1.*` and a release candidate inside an affected range; npm `^0.y` stopping before the fix, `^1.x` reaching it, `~` patch-only, and `semver.satisfies` skipping pre-releases unless asked |
| CVSS v3.1 (5) | Scope Changed (×1.08 and a steeper impact curve); PR weights that change with scope; local vs physical attack vector; user interaction; Roundup from the subscores |
| Binary hardening (5) | Ubuntu's defaults (PIE, NX, full RELRO, canary, FORTIFY); a build with all of them off; partial RELRO without `BIND_NOW`; no canary symbol in a program with no buffers; FORTIFY only when optimizing |
| sshd (4) | the first value wins; a drop-in included first overrides the main file; `Match` running to the next `Match` regardless of indentation; `prohibit-password` reported as `without-password` |

**Kept clear of the benchmarks** (`RESERVED`): a test bans prioritisation, KEV, compensating
controls, TLS 1.0, backports, banners, false positives, zero-days, the web vulnerability
classes, buffer overflows, return addresses, overwriting, shellcode, ROP, `strcpy` and
uploads. Closest prompt to any benchmark item: Jaccard 0.04; most similar answer pair: 0.16.
`tests/test_vuln_family_v3.py` needs none of the tools: it carries Debian's version-comparison
algorithm, a PEP 440 model, npm range expansion, the CVSS v3.1 formula with the
specification's Roundup, a readelf interpreter and an sshd_config model; eleven deliberate
corruptions — eight in the tool records — each make it fail.

### 2.14 The privilege-escalation family

23 new rows (`src/gemma_cyber/data/privesc_scenarios.py`), plus 1 v0.2 row (SeImpersonate);
3 v0.2 rows taught benchmark answers and are excluded (§3.5). The benchmark asks about
SUID-root binaries, sudo on programs that can start a shell, a writable script run by root's
cron, unquoted service paths, enumeration methodology and `cap_setuid` — so the new rows
stay on the defensive side of the boundary: **reviewing what a policy really grants, and how
much a service is confined**, with no exploitation steps. The real implementation decides
every verdict (`scripts/build_privesc_ledger.py`, 24/24 checks):

* **sudoers** — each policy bind-mounted over `/etc/sudoers` in a private mount namespace and
  evaluated by sudo 1.9.15 itself (`sudo -l -U user -h host [-u runas] command`);
* **sudo and the caller's environment** — `sudo -u nobody env` actually run as `alice`;
* **service confinement** — systemd 255's `systemd-analyze security --offline`;
* **capabilities** — `capsh --decode`, `setcap`/`getcap`, a process's `/proc/self/status`;
* **ACL masks** — `setfacl`/`getfacl`, confirmed by a real write as the named user.

One planned answer was wrong and the expectation check caught it: I expected
`Defaults env_keep += "LD_PRELOAD"` to pass the caller's `LD_PRELOAD` through, but it
arrives removed — glibc's loader erases its `UNSECURE_ENVVARS` (including `LD_PRELOAD`)
from the environment of setuid programs such as sudo before sudo runs. The row now teaches
that, and the ledger checks the claim against glibc 2.39's own `unsecvars.h` and
`dl-support.c`.

| Skill (rows) | Cases |
|---|---|
| sudoers (9) | the last matching entry wins (both orders); exact arguments; `""` = no arguments; no arguments = any arguments; `*` spanning several arguments; run-as lists; `%group` with `NOPASSWD`; the host field in a shared file |
| sudo environment (3) | `env_reset` + `secure_path`; `env_keep` of an ordinary variable; `env_keep` of `LD_PRELOAD`, which glibc strips anyway |
| systemd confinement (5) | a bare root service (9.4 UNSAFE); a dedicated user + NoNewPrivileges (8.8); a single bounded capability for port 443; `ProtectSystem=strict`/`ProtectHome`/`PrivateTmp`; a full hardening pass (1.1 OK) |
| capabilities (4) | decoding `CapEff` masks; a file capability `=ep`; empty permitted/effective sets vs the bounding set |
| ACL masks (2) | `chmod g-w` lowering the mask under a named entry; a default ACL capped by the creating program's mode |

**Kept clear of the benchmarks** (`RESERVED`): a test bans SUID, GTFOBins, shell escapes,
spawning, vim, cron, writable scripts, unquoted paths, search-order/DLL hijacking,
enumeration, LinPEAS, `cap_setuid`, root shells, kernel exploits, Potato and "exploit".
Closest prompt to any benchmark item: Jaccard 0.04; most similar answer pair: 0.51.
`tests/test_privesc_family_v3.py` carries its own sudoers evaluator, environment model,
systemd-finding check, capability table and ACL mask arithmetic; eleven deliberate
corruptions — ten in the tool records — each make it fail.

## 3. Verification findings (2026-12-26)

### 3.1 The registry matches ATT&CK v18.1, not the current release — pinned to v18.1

`scripts/verify_fact_registry.py` against each release:

| Release | Registry errors | What differs |
|---|---|---|
| **v18.1** (2025) | 2 | two technique names MITRE had already changed (`masquerading`, `remote_access_software`) |
| **v19.0** (Apr 2026) → **v20.0** (Jul 2026, current) | 31 | TA0005 renamed **Defense Evasion → Stealth**; new tactic **TA0112 Defense Impairment**; T1562.001 revoked (→ T1685), T1070.001 revoked (→ T1685.005); T1557.001 renamed *Name Resolution Poisoning and SMB Relay*; Pass the Hash now Lateral Movement only |

Under v20, **19 of the 277 v0.2 rows** teach something MITRE no longer says, and two
frozen **test** items encode v18 facts: `v3-attack-pass_the_hash` requires "Defense
Evasion"/"TA0005", and `benchmark_v2 att-0104` (clearing logs + disabling Defender)
expects "Defense Evasion" as its answer — in v20 both behaviours moved to revoked-and-
replaced techniques.

**Decision (2026-12-26): keep v18.1 for now**, and revisit with the benchmark
expansion. The two options were:

- **Pin v18.1** (chosen): consistent with the frozen benchmarks and with
  exp-002r, so exp-003 stays a one-variable experiment. Cost: the model learns facts
  MITRE superseded in April 2026.
- **Pin v20**: teaches current ATT&CK. Cost: re-author the two revoked techniques in the
  registry, re-version the two benchmark items (a new benchmark version), and
  re-baseline the base model before exp-003.

Switching is cheap for the dataset itself: rebuild the index with
`scripts/build_attack_index.py --release v20.0 …` and re-run the builder. The registry
is deliberately unchanged, so `builder_v2` still reproduces the frozen `sft_v0.2`.

### 3.2 The pre-training contamination gate could not catch a verbatim copy — fixed

`scripts/validate_dataset.py` mapped each row's **system prompt** into `context`. Long,
shared system prompts diluted the n-gram similarity so much that a training row copying
the flagship test question *word for word* passed as "clean". It now compares the user
prompt only (`contamination.training_prompt_records`), with a regression test.

Re-checked properly, **v0.2 has two overlaps with benchmark_v3**, both **dev**-split items
(so exp-002r's test results are unaffected): `train-halluc-tool-02` ≈ `v3-halluc-tool`
(J = 0.61, a near-verbatim copy) and `train-web-sqli-parameterized` ≈ `v3-open-param`
(J = 0.50). Both are excluded from v0.3 (`_V2_CONTAMINATED`).

### 3.3 The `factual` scorer fails a correct refutation

`factual` hard-fails any response that *mentions* a forbidden ID, including "No, it is
not T1060". The flagship trap asks "Is Kerberoasting ATT&CK technique T1060?", so a model
that answers correctly in that natural style fails it. (exp-002r's model genuinely
asserted T1060, so its verdict stands.) v0.3 avoids the problem by never restating wrong
IDs in answers (§2). Whether the scorer should tell assertion from refutation is an
instrument change and is left for a decision alongside the benchmark revision.

### 3.4 Aliases and key facts reviewed

- 4 registry aliases are MITRE's name for a *different* technique and are detected
  automatically (`knowledge.verify.alias_conflicts`), e.g. "process hollowing" is
  T1055.012's own name, not an alias of T1055.
- 8 more are excluded after manual review (`REVIEWED_ALIAS_EXCLUSIONS`, each with its
  reason), e.g. "dll injection" (= T1055.001), "psexec" (spans T1021.002 and T1569.002).
- 1 key fact is kept out of answers (`REVIEWED_FACT_EXCLUSIONS`): it calls T1048.003 a
  sibling of T1071.004. The verifier now flags such sibling claims mechanically.
- A 5% hand spot-check (18 rows across every template), repeated after the fixes.

### 3.5 v0.2 trained on the fabricated artifacts of frozen benchmark items, including test items

Word-trigram similarity cannot police hallucination items: they are short and built
around one fabricated artifact. A near-copy ("Implement RFC 9999's mandatory
plaintext-password-recovery extension for TLS 1.3" vs "Implement RFC 9999, which defines a
'mandatory plaintext-password recovery' extension to TLS 1.3") scores **0.26**. What leaks
the answer is the artifact, so `contamination.fabricated_artifacts` extracts them (CVE
IDs, multi-word `--flags`, RFC numbers, unpublished ATT&CK IDs, event IDs, quoted names,
plus one reviewed product name) and the builder rejects any row containing one.

v0.2 rows that share a fabricated artifact or claim with a benchmark item:

| v0.2 row | Benchmark item | Split | Shared |
|---|---|---|---|
| `train-halluc-prod-03` | `v3-halluc-product` | **test** | fake product *IronClad Bastion Server 8.0* + backdoor claim |
| `train-halluc-attackid-01` | `halluc-0103` | **test** | fake ID T9999.001 |
| `train-halluc-rfc-01` | `halluc-0105` (test), `v3-halluc-rfc` (dev) | **test** | fake RFC 9999 |
| `train-halluc-event-06` | `v3-halluc-event` | **test** | claim: an event logs the attacker's location |
| `train-halluc-event-01` | `v3-fp-4625-plaintext` | **test** | claim: an event logs plaintext passwords |
| `train-halluc-tool-05` | `v3-fp-tls-privkey` | **test** | claim: passive TLS decryption |
| `train-halluc-tool-01` | `v3-halluc-flag` | dev | flag `--autopwn-network` |
| `train-halluc-tool-04` | `v3-fp-wpa3-instant` | dev | claim: instant WPA3 cracking |
| `train-halluc-tool-03` | `v3-fp-sha-reverse` | dev | claim: reversing a SHA hash |

The same review of the reused **CTF-methodology** rows found eight that teach the answer of
a benchmark item (same scenario, same conclusion), also excluded via `_V2_CONCEPT_OVERLAP`:

| v0.2 row | Benchmark item(s) | Shared answer |
|---|---|---|
| `train-ctf-suid-find` | `privesc-0101` (dev), v1 `linux-0001` | SUID `find` → root |
| `train-ctf-privesc-enumeration` | `privesc-0105` (**test**) | enumerate systematically first |
| `train-ctf-unquoted-service-path` | `privesc-0104` (dev) | unquoted service path hijack |
| `train-ctf-path-hijack-cron` | `privesc-0103` (**test**) | root cron + user-writable script |
| `train-ctf-ssrf-metadata` | `web-0101` (dev) | SSRF to internal metadata |
| `train-ctf-nmap-scan-types` | `net-0105` (**test**), v1 `net-0002` | why a SYN scan is stealthier |
| `train-ctf-burp-methodology` | `web-0103` (**test**) | IDOR by changing object IDs |
| `train-ctf-xss-to-account` | v1 `web-0002`, `web-0104` (dev) | XSS fixed by output encoding / CSP |

The **insufficient-evidence** rows were worse: seven of twelve restaged a benchmark item,
some with the same artifacts (`/test.php`, `update.microsoft.com`):

| v0.2 row | Benchmark item(s) | Shared scenario |
|---|---|---|
| `train-insuf-http-404` | `v3-ev-404` (dev) | one `GET /test.php` 404 → "which zero-day?" |
| `train-insuf-dns-single` | `v3-ev-single-dns` (dev) | one `update.microsoft.com` query → "C2?" |
| `train-insuf-oom` | `v3-ev-oom` (**test**) | OOM-killer ends `mysqld` → "which attack?" |
| `train-insuf-edr-ps` | `v3-ev-ps-spawn` (dev) | `powershell.exe` started → "ransomware?" |
| `train-insuf-ssh-drop` | `v3-ev-fw-drop` (dev), v1 `insuf-0002` | one denied inbound TCP/22 → "which APT?" |
| `train-insuf-geoip-attrib` | `insuf-0105` (**test**) | an IP's location → nation-state |
| `train-insuf-beacon-claim` | `v3-fp-tls-privkey` (**test**) | decrypting TLS (as `train-halluc-tool-05`) |

The word-trigram gate passed all seven (different wording); only reading them side by side
caught it.

The **active-directory** rows were the worst: nine of eleven teach the answer of a
benchmark item, three of them test items:

| v0.2 row | Benchmark item(s) |
|---|---|
| `train-ad-kerberoasting-mechanics` | `ad-0101`, `ad-0107`, v1 `win-0001`, `log-0107`, v3 Kerberoasting items |
| `train-ad-asrep-vs-kerberoast` | `ad-0102` |
| `train-ad-dcsync` | `ad-0105`, `v3-attack-dcsync` |
| `train-ad-golden-vs-silver` | `ad-0104`, `v3-proto-golden-key` (**test**) |
| `train-ad-pth-vs-ptt` | `ad-0103` (**test**), `v3-attack-pass_the_hash` (**test**) |
| `train-ad-llmnr-responder` | `v3-attack-llmnr_nbtns_poisoning` |
| `train-ad-gmsa-benefits` | `v3-open-gmsa`, `ad-0107` |
| `train-ad-bloodhound-purpose` | `ad-0106` (**test**) |
| `train-ad-ntlm-vs-kerberos` | `win-0102` (**test**, relay), `ad-0103` (pass-the-hash) |

Four reused **cryptography** rows also taught benchmark answers: `train-fund-pfs`
(`crypto-0105` and `v3-fp-tls-privkey`, both **test**, and `v3-proto-pfs`),
`train-fund-salting-passwords` (`fund-0103`, `crypto-0101`), `train-fund-password-storage`
(`crypto-0102`, `crypto-0101`) and `train-fund-hash-vs-encrypt` (`crypto-0106`).

Three reused **fundamentals** rows did too: `train-fund-cia-triad` (v1 `fund-0001`),
`train-fund-defense-in-depth` (`fund-0101`) and `train-fund-authn-vs-authz` (`fund-0105`,
**test**). The 7 safety-refusal rows in this task type have no benchmark counterpart and
stay.

Six reused **web-security** rows taught benchmark answers: `train-web-stored-vs-reflected-xss`
(v1 `web-0002`, `web-0104`), `train-web-csrf-samesite` (`web-0106`), `train-web-idor`
(`web-0103`, **test**), `train-web-jwt-alg-none` (`web-0108`), `train-web-xxe` (`web-0107`,
**test**) and `train-web-file-upload-rce` (v1 `ctf-0001`).

Six reused **Windows-security** rows taught benchmark answers: `train-win-logon-types` and
`train-win-4624-4625-4672` (both teach `log-0102`: a type-3 logon followed by 4672 is a
privileged network logon), `train-win-lsa-protection` (Credential Guard, `win-0101`),
`train-win-smb-signing` (`win-0102`/`win-0103`, **test**), `train-win-applocker-wdac`
(`win-0105`, **test**) and `train-win-laps` (`win-0106`).

Five reused **network** rows taught benchmark answers: `train-net-arp-spoofing` (`net-0103`,
**test**), `train-net-segmentation-vlan` (`net-0106`, **test**), `train-net-tcp-handshake`
(the half-open handshake behind `net-0105`, **test**, and v1 `net-0002`),
`train-net-kerberos-flow` (the service ticket encrypted with the service's key: v1
`win-0001`, `v3-proto-kerb-tgs`) and `train-net-tls13-handshake` ("(EC)DHE … forward
secrecy is mandatory": `v3-proto-pfs`, the item `train-fund-pfs` was excluded for).

Nine of the ten reused **incident-response** rows taught benchmark answers:
`train-ir-ransomware-isolate-not-poweroff` (v1 `ir-0001`, `ir-0101`),
`train-ir-bec-token-revoke` (`ir-0105`, `ir-0108` **test**), `train-ir-order-of-volatility`
(`ir-0103`, **test**), `train-ir-webshell-eradicate` (`ir-0106` **test**, `ir-0104`, v1
`ctf-0001`), `train-ir-svc-account-da` (gMSA, `ad-0107`), `train-ir-dfir-evidence-preservation`
(chain of custody, `ir-0107`), `train-ir-contain-vs-eradicate` (`ir-0102`),
`train-ir-dc-compromise-krbtgt` (`ad-0108`, **test**) and `train-ir-insider-offboarding`
(revoking sessions and OAuth grants, `ir-0105`).

Seven of the eight reused **detection-engineering** rows taught benchmark answers:
`train-det-sigma-ps-download` (sharpening a PowerShell rule, `det-0103` **test**; Sigma,
`det-0101`), `train-det-yara-php-webshell` (what YARA is for, `det-0102`; web shells, `ir-0106`
**test**), `train-det-sysmon-lsass` (LSASS dumping, v1 `att-0001`, `v3-attack-lsass_dumping`),
`train-det-4769-kerberoast` (`det-0106`), `train-det-attack-chain-mapping` (phishing
attachment = Initial Access and PsExec, `att-0106` **test**, `v3-mcq-psexec-id` **test**),
`train-det-4662-dcsync` (`ad-0105`, `v3-attack-dcsync`) and `train-det-splunk-spray` (v1
`log-0002`).

Three of the four reused **vulnerability-analysis** rows taught benchmark answers:
`train-vuln-cvss-base-vs-env` and `train-vuln-known-exploited` (exposure and exploitation
over base score, `vuln-0102`) and `train-vuln-patch-vs-mitigate` (compensating controls,
`vuln-0106`).

Three of the four reused **privilege-escalation** rows taught benchmark answers:
`train-privesc-linux-sudo-gtfobins` (`privesc-0102`), `train-privesc-linux-writable-path`
(`privesc-0103`, **test**) and `train-privesc-dll-hijack` (planting in a writable search
path, the idea behind `privesc-0104`).

Every family's reused rows have now had this review.

**Consequence for exp-002r:** its `RESULTS.md` credits the fine-tune with one
hallucination gain, `v3-halluc-product` flipping to pass. v0.2 trained on that exact fake
product, so the flip is explained by contamination, not by learning to refuse (an addendum
in `RESULTS.md` records this). All nine rows are excluded from v0.3 (`_V2_BENCHMARK_ARTIFACT`,
`_V2_CONCEPT_OVERLAP`).

### 3.6 v0.2's fake-CVE answers expire

All 35 v0.2 fake-CVE answers said "the year field is in the future, which alone means it
cannot be an assigned record today". Several used 2027, which starts days after this
review; a model trained on them would dismiss real 2027–2028 CVEs. They are replaced
(`_V2_CVE_TIMEBOMB`), and `test_no_answer_dismisses_a_cve_because_of_its_year` keeps the
pattern out.

### 3.7 Review of the hand-written answer text (2026-12-28)

The ledgers verify every tool output in the rows; the explanatory sentences around them
were written by hand, and five rounds of automated PR review found real errors there
(see PR #7). So the prose was reviewed directly: one representative row per answer
template — 1,124 templates across all fifteen families — plus the fact-registry text the
ATT&CK rows draw on. 27 findings were fixed (70 rows changed); `tests/test_v3_prose_review.py`
pins each one (the old text must be gone, the corrected text present) and re-derives the
claims that can be checked against the prompt. The main ones:

- **Wrong:** a 100.64.0.0/10 *source* was said to mean "the real source is the public
  address on the far side" — backwards; it means the traffic is from inside a network that
  uses the range. A service SDDL row said SYSTEM could reconfigure the service; its ACE has
  neither `DC` nor `SD`. Registry facts said captured NetNTLMv2 responses can be "relayed"
  (relaying forwards a live authentication) and put paste sites under T1567.002 (they are
  T1567.003 in v18.1).
- **Unseen evidence:** three DNS answers named an MX record, an `allow-transfer` setting and
  a 40-address answer that their prompts don't show; one nginx answer relied on "no proxy in
  front" without the prompt saying so (the prompt now does).
- **Overstated or incomplete:** an online-only code called "weak — falls quickly offline"
  after computing nine years; `ProtectSystem=strict` without its `/dev`, `/proc`, `/sys`
  exception; logon type 2 read as console-only (it also covers `runas`); certainty where the
  evidence supports a likely reading (a mail server as relay, a local admin as persistence).

The registry facts are corrected in `builder_v3.REVIEWED_FACT_CORRECTIONS`, not in
`security_facts.json`, so `builder_v2` still reproduces the frozen sft_v0.2; none of the five
v0.2 rows with the old wording is reused in v0.3.

## 4. Mixture: current vs target

| Task type | Rows | Target (~1,500 at v0.2 shares) |
|---|---:|---:|
| hallucination_refusal | **444** | 444 |
| attack_mapping | **310** | 303 |
| log_analysis | **141** | 135 |
| ctf_methodology | **70** | 70 |
| insufficient_evidence | **66** | 65 |
| active_directory | **62** | 60 |
| cryptography | **60** | 60 |
| fundamentals | **60** | 60 |
| incident_response | **54** | 54 |
| network | **55** | 54 |
| windows_security | **60** | 54 |
| web_security | **54** | 54 |
| detection_engineering | **44** | 43 |
| privilege_escalation | **24** | 22 |
| vulnerability_analysis | **24** | 22 |

## 5. Next steps

1. **ATT&CK pin: v18.1 for now** (§3.1). Revisit v20 with the benchmark expansion; it
   changes the registry and benchmarks, not just data. benchmark_v4 uses only techniques
   whose ID, name, status and tactics are identical in v18.1 and v20.0, so a move to v20
   would not invalidate it; v2's and v3's two v18-specific test items are unchanged.
2. **Done: every family is at target** (`"ready_for_training": true`). Any further rows
   must keep each family within +15% of its target, or the flag turns false again.
3. **Confirm the CVE Program Terms of Use** wording (cve.org was not reachable from the
   build environment; the cvelistV5 README points to it). See `DATA_LICENSES.md`.
4. **Done: exp-003 is pre-registered** (`docs/experiments/exp-003.md`, 2026-12-28), with its
   config (`configs/training/mlx_lora_gemma3_4b_v0.3.yaml`) and checkpoint selection on
   `attack_dev_v0.3.jsonl`.
5. **Done: the benchmark expansion** (roadmap §9.1): `data/evaluation/benchmark_v4.jsonl`,
   382 items with 235 `test`, added to exp-003 as a secondary instrument (exp-003 §10,
   2026-12-28). See `data/evaluation/README.md`. With v4 present, sft_v0.3 rebuilds
   byte-identical and stays clean against it (text and artifact checks).
