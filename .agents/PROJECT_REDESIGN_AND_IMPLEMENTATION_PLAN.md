# From model experiment to independent defensive assistant

<a id="s1"></a>

## 1. Document metadata

**Decision proposal · 2027-01-02 · revision 1 · owner review required.** Research and source snapshot on that date. [NovrusShehaj/Gemma4-CyberAi](https://github.com/NovrusShehaj/Gemma4-CyberAi) is public. Git remote `origin` uses `git@github.com:NovrusShehaj/Gemma4-CyberAi.git`. Default and target branch `main`, reviewed at [8b54c0a483b38e9822ef534c5922fd216b824582](https://github.com/NovrusShehaj/Gemma4-CyberAi/tree/8b54c0a483b38e9822ef534c5922fd216b824582). The initial clean local `main` at `47e40d9` was 50 commits behind. Verified the requested checkout under `Github/NovrusShehaj/Gemma4-CyberAi` and used a separate worktree at the fetched remote SHA. Paths below are repository-relative. **Only this plan is authorized now.** Sections 3, 10–16 report evidence. Future behavior, estimates and ADRs are proposals unless explicitly marked observed. `<project>` stands for the eventual approved command.

### Contents

[1. Document metadata](#s1) · [2. Executive summary](#s2) · [3. Original project direction](#s3)

[4. Revised project direction](#s4) · [5. Product vision](#s5) · [6. Product pillars](#s6)

[7. Goals](#s7) · [8. Non-goals](#s8) · [9. Target audience](#s9)

[10. Current repository assessment](#s10) · [11. Existing implementation inventory](#s11) · [12. Component disposition matrix](#s12)

[13. Technical debt assessment](#s13) · [14. Decepticon architectural review](#s14) · [15. Industry research](#s15)

[16. Reference project comparison](#s16) · [17. Proposed project names](#s17) · [18. Recommended project identity](#s18)

[19. Technology stack evaluation](#s19) · [20. Final technology stack recommendation](#s20) · [21. Architecture decision records](#s21)

[22. High-level system architecture](#s22) · [23. Proposed repository structure](#s23) · [24. Migration strategy](#s24)

[25. CLI architecture](#s25) · [26. Core runtime architecture](#s26) · [27. Provider architecture](#s27)

[28. Provider compatibility matrix](#s28) · [29. Authentication architecture](#s29) · [30. Subscription compatibility research](#s30)

[31. Credential management](#s31) · [32. Session and context management](#s32) · [33. Configuration management](#s33)

[34. Permission architecture](#s34) · [35. Security and privacy requirements](#s35) · [36. Desktop architecture](#s36)

[37. Local inference architecture](#s37) · [38. Long-term model strategy](#s38) · [39. Model evaluation strategy](#s39)

[40. Data governance](#s40) · [41. Testing strategy](#s41) · [42. CI/CD strategy](#s42)

[43. Packaging and distribution](#s43) · [44. Documentation strategy](#s44) · [45. Implementation roadmap](#s45)

[46. Detailed phase specifications](#s46) · [47. Master task backlog](#s47) · [48. Pull request strategy](#s48)

[49. Dependency graph](#s49) · [50. MVP definition](#s50) · [51. Release milestones](#s51)

[52. Resource estimates](#s52) · [53. Cost estimates](#s53) · [54. Risk register](#s54)

[55. Success metrics](#s55) · [56. Deferred functionality](#s56) · [57. Open architectural questions](#s57)

[58. First 10 actionable implementation tasks](#s58) · [59. Instructions for future implementation agents](#s59) · [60. References and research sources](#s60)

<a id="s2"></a>

## 2. Executive summary

Make the existing streaming chat path useful without granting workspace access. Ship a small installable CLI where the user can ask a question of a local model, see a response in progress, cancel, resume a saved conversation and deliberately send selected context to a different provider. Prove this with synthetic streams first. The most important new feature is a trustworthy answer to **what leaves my computer on this turn?**

Keep Python and one wheel. Extract transport-neutral events and deterministic policy from the existing opt-in agent. Preserve the evaluation and hosted generation contract. Spend the first two implementation phases proving a tool-free local loop. Add cloud credentials only behind a destination-bound consent check. Separate CLI v1 from optional TUI polish. Share the Python core directly with a Qt desktop client. Preserve the negative training result and fund no new training until comparative evaluation justifies it.

<a id="s3"></a>

## 3. Original project direction

[README](../README.md), [strategy](../PROJECT_PLAN.md), [training roadmap](../Gemma4-CyberAI-Training-Roadmap.md) and [terminal plan](../GEMMA4_TERMINAL_AGENT_IMPLEMENTATION_PLAN.md) describe overlapping efforts around local specialization, controlled promotion, serving and later agent capabilities. The actual reference tag is `gemma3:4b`. [exp-002r](../experiments/exp-002r-gemma3-cyber-v0.2/RESULTS.md) held the regression guard but missed the targeted bar. [exp-003](../docs/experiments/exp-003.md) is a preregistration. Its existence does not establish an improvement.

<a id="s4"></a>

## 4. Revised project direction

Change the unit of success from a promoted checkpoint to a completed, inspectable task. A first example is turning a pasted dependency notice into a cited maintenance checklist, marking missing version information and keeping the transcript local by choice. For the same input, users should be able to compare providers without implicitly forwarding an earlier discussion.

<a id="s5"></a>

## 5. Product vision

A personal defensive engineering assistant with an explicit data boundary. Start with explanation and drafting. A bounded workflow can collect user-selected evidence, request clarification, draft and check a report against source labels, then stop for review. No background actor or general-purpose execution is required.

<a id="s6"></a>

## 6. Product pillars

|Order|Product|Durable asset|Independent exit|
|---|---|---|---|
|1|CLI|Turn contract, identity, safety, local history|Useful offline with an installed supported model|
|2|Desktop|Second view over that contract|User can move between clients without conversion|
|3|Project-owned specialization|Governed evaluations and optional open weights|Publish a scorecard even if no model beats baseline|

“Project-owned” means our contributions and release process. Rights in a base model remain with its licensor. Hosted inference is a separate business decision.

<a id="s7"></a>

## 7. Goals

One installation path, legible errors, cancellable streams, real provider choice, portable identity-free export, bounded costs and reversible upgrades. Preserve reproducible scoring. Allow a new model served on an existing protocol to require only a tested profile.

<a id="s8"></a>

## 8. Non-goals

No offensive automation, vulnerability discovery, credential operations on external systems, unattended changes, arbitrary shell, background indexing, remote workspace control, implicit uploads, model training by default, or account resale. No mandatory daemon, hosted account, graph store, extension marketplace, team synchronization or full-screen UI.

<a id="s9"></a>

## 9. Target audience

First serve independent developers, maintainers and administrators who can supply a model endpoint or API key and review a proposed answer. Optimize for a single local OS account. Later add accessible desktop workflows for students, IT and security operations staff and reproducible comparisons for researchers. Multi-user compliance, incident custody and managed fleet operation need separate controls. Drafts always require human review.

<a id="s10"></a>

## 10. Current repository assessment

Fetched heads and checked repository metadata, history, GitHub issues, PRs and branch protection. First-parent milestones include `7119e1b` (evaluation hardening), `f39c487` in its merged history (agent), #4/#5, #6 (`f7e95c2`) and #7 (`8b54c0a`). Open at review were [#8](https://github.com/NovrusShehaj/Gemma4-CyberAi/pull/8) (`cursor/exp-003-run-prep-7dc2`, `0939b83`) and draft [#9](https://github.com/NovrusShehaj/Gemma4-CyberAi/pull/9) (`fix/shell-capture-lifecycle`, `9e5fa40`). These and main were the remote heads. No open non-PR issues returned. Coordinate #8 before research work and #9 before touching legacy runtime boundaries. Neither is assumed merged. Local historical branches are outside scope.

No tracked `AGENTS.md` or `.agents/` at this pin. [Copilot guidance](../.github/copilot-instructions.md) calls for shared inference. [Agent provider source](../src/gemma_cyber/agent/providers/base.py) explicitly separates multi-message chat from benchmark generation. Clarify that distinction before moving imports. [Earlier TODO](../.claude/TODO-230826.md), [model handoff](../.claude/next-model-improvement.md), [production plan](../.claude/PRODUCTION-READINESS-PLAN.md) and [run analysis](../agents/opus4-8.md) are historical evidence. For example the TODO's private-repository snapshot is stale. Preserve them and reconcile priorities by owner decision. The [other readiness plan](../.claude/claud-prod-plan.md) concerns hosted launch, [the training brief](../.zcode/plans/plan-sess_1ddaa87d-1261-42b6-ac8d-b8f7f063c750.md) predates this pivot, and `.kilo/skills/jupyter-notebook/` contains authoring aids. None authorizes new runs.

**Baseline actually executed** using the existing Python 3.12 environment in the isolated source tree. Initial invocation without exported source path had 156 passes and three subprocess import failures. With `PYTHONPATH` explicitly pointing at the reviewed source, all 159 passed. This covers selected local contracts only. No fresh locked install, full suite, scanner, Docker, deployed service, actual provider, browser, platform matrix or training claim.

```sh
PYTHONPATH="$PWD/src" python -m pytest tests/agent/test_{providers,config,sessions,context,sanitize,import_boundary}.py tests/test_inference_{engine,registry}.py -o addopts='' -q
```

<a id="s11"></a>

## 11. Existing implementation inventory

Under [src/gemma_cyber](../src/gemma_cyber) (abbreviated `G` below), `cli/main.py` and `api/app.py` use the inference layer with an Ollama client. `agent/cli.py` instead builds a workspace, context, tool registry, renderer and chat provider. `AgentRuntime.run_turn` is asynchronous around synchronous provider iterators. `ask`, `run`, interactive resume, session operations, models, tools, doctor and config already have command handlers. `[agent]` is an optional installation extra. `agent/config.py` strips credential-shaped fields and file-requested trusted mode. The default agent mode is read-only, which can still expose context. The other CLI and hosted API must stay free of agent imports.

[pyproject](../pyproject.toml) declares `gemma-cyber` 0.1.0, Python 3.11–3.12, Hatchling, requests, Pydantic, PyYAML and optional API, agent and dev groups. [CI](../.github/workflows/ci.yml) uses uv.lock, Ruff, mypy, pytest, Bandit, pip-audit, Gitleaks, wheel/base/extra smoke and container checks on Ubuntu. [Dockerfile](../Dockerfile) serves the API. [Compose](../docker-compose.yml) pairs it with Ollama. [Production overlay](../docker-compose.prod.yml), [environment example](../deploy/prod.env.example) and nginx/TLS references are deployment material. Setup uses package scripts and uv. No standalone desktop installer was identified.

Counted JSONL lines in `data/evaluation/benchmark_v1…v4` (25, 112, 47, 382) and `data/training/sft_v0.1…v0.3` (360, 277, 1,528). Counts do not certify quality. [Data ledger](../DATA_LICENSES.md) lists 235 v4 test items and unresolved CVE terms. There are separate knowledge ledgers, builder scripts, experiment reports and MLX/cloud dependencies. No evidence of a shipped native credential vault, general subscription login, native desktop client or production custom checkpoint. The fake provider is a real test double. Training scaffolds and documented next steps have different evidentiary weight from measured runs.

<a id="s12"></a>

## 12. Component disposition matrix

|Component|Current Location|Current Status|Recommended Action|Target Phase|Justification|
|---|---|---|---|---|---|
|Base CLI|`G/cli/main.py`, `tests/test_cli.py`|Operator commands|KEEP|01|Existing scripts depend on exits and eval|
|Hosted service|`G/api/{app,auth,schemas,security,server}.py`, `web/`|FastAPI and web assets|KEEP|01|No-tools boundary tested in `tests/agent/test_import_boundary.py`|
|Generation|`G/inference/{engine,config,errors}.py`, `G/clients/ollama_client.py`|Ollama-backed|KEEP|02|Frozen single-turn scorecards|
|Promotion|`G/inference/registry.py`, `data/models/registry.json`|Gated base and experiment entries|REUSE|10|Evidence record differs from discovery|
|Terminal|`G/agent/cli.py`, `ui/{render,repl,approvals}.py`|Typer, Rich, prompt_toolkit|REFACTOR|01–04|Extract presentation from composition|
|Events|`G/agent/{types,events,runtime}.py`|Turn loop and limits|REUSE|01|Keep event semantics without implicit tools|
|Chat|`G/agent/providers/{base,fake,ollama_chat,openai_compat}.py`|Sync streams and fixtures|EXTEND|02–04|Normalize completion and cancellation|
|Config|`G/agent/config.py`|TOML, XDG, env key lookup|REFACTOR|03|Separate trust and native paths|
|Context|`G/agent/context.py`|Packing, untrusted wrappers, estimates|REUSE|05|Keep budgets, remove automatic workspace stub from new path|
|Sessions|`G/agent/sessions.py`|Metadata, JSONL, undo snapshots|REPLACE|05|Transactional new store, explicit old import|
|Controls|`G/agent/{permissions,workspace,audit,sanitize}.py`|Guards and audit|EXTEND|01,06|Require outbound consent separately|
|Execution|`G/agent/tools/`, `codec.py`|Legacy opt-in|DEFER|06|Exclude from new graph, coordinate #9|
|Container|`Dockerfile`, `deploy/`, `scripts/restore_drill.py`|Service ops|DEFER|11|No CLI daemon needed|
|Packaging|`pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`|Wheel and smoke|EXTEND|01,07|Test new extra in clean environments|
|Evaluation|`G/evaluation/`, `configs/eval_success_criteria.md`, `scripts/{run_baseline,rescore,judge_calibration}.py`|Harness and scorers|REUSE|09|Keep frozen scoring apart from new rubric|
|Data|`G/data/`, `G/knowledge/`, `scripts/check_contamination.py`|Schemas, builders, ledgers|INVESTIGATE|09|Revalidate rights and defensive scope per row|
|Training|`G/training/`, `configs/training/`, `notebooks/`, `scripts/train_{mlx_lora,qlora}.py`|Experimental pipelines|DEFER|10|Preserve reproducibility without shipping ML deps|
|Model recipes|`Modelfile`, `Modelfile.template`, `scripts/verify_gguf_export.py`|Ollama-specific|KEEP|10|Useful comparison artifacts|
|Old plans|Root plans and `.claude/`|Mixed vintage|ARCHIVE|01|Label historical in an index after approval, leave files intact|

<a id="s13"></a>

## 13. Technical debt assessment

1. `agent/cli.py:253–351` constructs capability-bearing dependencies and a workspace stub at startup. A new chat entry should compose only requested capabilities. Preserve the existing base-extra smoke and import test.
2. `agent/providers/openai_compat.py:95–135` skips malformed JSON and reaches a final done after loop exit, whereas `ollama_chat.py:149–156` distinguishes truncation. Require protocol-specific terminal proof before committing an answer.
3. `agent/config.py` and `inference/config.py` serve different consumers. Do not silently merge their env namespaces. Session JSONL plus separate metadata cannot provide a single multi-record commit. Keep original files for rollback.
4. README benchmark descriptions predate v4 and the package description is still model-specific. CI assumes a narrow interpreter range and Ubuntu. `Dockerfile` references a mutable base tag. Treat support expansion, release reproducibility and commercial rights as open work. A test-count badge cannot resolve them.

<a id="s14"></a>

## 14. Decepticon architectural review

Reviewed [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/README.md) at `89443061d9f16848b5337f47568c0e558cc81179`, source only. [v3.0.0](https://github.com/BitterSecurity/Decepticon/releases/tag/v3.0.0) was the latest release returned by GitHub. The [architecture page](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/docs/architecture.md) refers to an older SHA and v2 publication. The [parity tracker](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/docs/v3-parity.md) explicitly leaves migration, checkpoint, runtime and live isolation gates open. Do not infer upgrade safety from a version number.

**Source trace**

1. [Go launcher](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/launcher/main.go) dispatches to [commands](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/launcher/cmd/root.go), with [install control](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/launcher/cmd/infracontrol/install.go) and [embedded env template](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/launcher/internal/config/config.go). The [TypeScript entry](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/tui/src/index.tsx) and [manifest](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/tui/package.json) show Ink, React, LangGraph SDK, Markdown, Zod and Vitest. The interface has its own build and lifecycle. A LangGraph-named client dependency alone says little about server implementation.
2. [Compose](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/docker-compose.yml) runs a Quantum image under the historical service name. The [Rust server](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/bin/server.rs) selects backend wiring, [agent assembly](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/agent.rs) composes middleware including summarization, and [invocation](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/quantum_invocation.rs) verifies resume receipts. The [Python workspace](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/pyproject.toml) still includes framework, core and SDK. This is a migration with real coordination costs.
3. [Route selection](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/model_route.rs) distinguishes direct and LiteLLM paths. [Role profiles](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/role_models.rs), [proxy config](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/config/litellm.yaml) and [timeout handling](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/llm_timeout.rs) show why model identity, routing and deadlines deserve separate fields. A listed route does not establish entitlement or conformance.
4. [UI hook](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/tui/src/hooks/useAgent.ts) manages thread identity, interrupts and resume. [Shared session derivation](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/shared/streaming/src/sessions.ts) groups events without React. [Recovery](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/tui/src/utils/streamRecovery.ts) allows one cursor-based reattachment on eligible failures. Separate progress from terminal result. The 1,647-line hook is a warning against putting protocol and lifecycle decisions in views. A bare provider stream may have no cursor.
5. [Host store](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/work_store.rs) separates approval state from mounted content. [Optional human gate](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/hitl.rs) has timeout policy. [Event middleware](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/event_log.rs) and [redaction](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/runtime/quantum-agent/src/telemetry/redact.rs) give concrete instrumentation boundaries. Compose includes PostgreSQL, separate gateway and sandbox services. Isolation is a deployment property requiring independent tests. For chat, remove execution authority and external telemetry entirely.
6. [Contributing](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/CONTRIBUTING.md), [release guidance](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/RELEASE.md), [hook tests](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/clients/tui/src/hooks/useAgent.test.tsx), [Compose persistence tests](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/tests/test_compose_langgraph_persistence.py) and [installation transaction tests](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/tests/test_install_transaction.sh) make packaging and recovery visible to contributors. Borrow the habit of testing interrupted installation. Avoid a multi-language installer and service stack for a local prompt.

**Reuse decision.** Both [reference](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/LICENSE) and [current code](../LICENSE) use [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0). Commercial use and modification are generally permitted subject to terms. For redistributed covered code include the license, retain applicable attribution and notices, mark changed files and carry applicable NOTICE content. Observe patent conditions and absence of a general trademark grant. [Third-party inventory](https://github.com/BitterSecurity/Decepticon/blob/89443061d9f16848b5337f47568c0e558cc81179/THIRD_PARTY_LICENSES.md) includes separate MIT material with notice obligations. [Ink](https://github.com/vadimdemedes/ink) and [React](https://github.com/facebook/react/blob/main/LICENSE) use MIT, [LiteLLM](https://github.com/BerriAI/litellm/blob/main/LICENSE) separates enterprise terms from MIT portions. Inventory transitive dependencies, containers, assets and data independently before redistribution. Prefer independently written contracts and tests. No borrowed code, branding, prompts, corpora or auth handlers. Obtain separate legal clearance before redistributing third-party materials.

<a id="s15"></a>

## 15. Industry research

GitHub metadata, default-branch READMEs and license indicators checked on the research date. “Open” means unarchived at lookup, with no support guarantee. These are documented features, not runtime tests. The right column states a design inference and its limit.

|Project and repository|Status and code license|Public surface|Decision for this project|
|---|---|---|---|
|[OpenCode](https://github.com/anomalyco/opencode)|Open, MIT|Terminal and beta desktop, [providers](https://opencode.ai/docs/providers/)|Separate provider profiles from UI. Avoid beta desktop coupling|
|[Claude Code](https://github.com/anthropics/claude-code)|Open public repo, proprietary product, [terms](https://www.anthropic.com/legal/commercial-terms)|Terminal workflow, [settings hierarchy](https://code.claude.com/docs/en/settings), native installers|Show config source. Never infer OAuth rights from CLI login|
|[Codex](https://github.com/openai/codex)|Open, Apache-2.0|Local CLI and [app-server](https://developers.openai.com/codex/app-server/) threads, events, approvals|Use event vocabulary in-process until another runtime needs IPC|
|[Gemini CLI](https://github.com/google-gemini/gemini-cli)|Open, Apache-2.0, enterprise focus, [consumer transition](https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals)|Terminal and GEMINI.md context|Offer explicit project instructions. Do not rely on consumer quota|
|[Kilo Code](https://github.com/Kilo-Org/kilocode)|Open, MIT, features directed to v2|Editor clients, CLI and platform builds|Separate runtime from gateway. Minimize parallel release lines|
|[Cline](https://github.com/cline/cline)|Open, Apache-2.0|IDE, terminal, desktop and SDK|Share typed turn contract. Skip an IDE extension|
|[Roo Code](https://github.com/RooCodeInc/Roo-Code)|Archived, Apache-2.0, extension shutdown|Historical modes|Prefer portable exports over dependence on a marketplace|
|[Aider](https://github.com/Aider-AI/aider)|Open, Apache-2.0, last push observed May 2026|Terminal, local models and selected context|Small prompt loop first. No implicit repository upload|
|[Continue](https://github.com/continuedev/continue)|Apache-2.0, README says maintenance ended with 2.0.0 despite unarchived flag|CLI and editor plugins|Budget ongoing maintenance per surface|
|[Hermes](https://github.com/NousResearch/hermes-agent)|Open, [MIT with OAuth notice](https://github.com/NousResearch/hermes-agent/blob/main/LICENSE)|TUI, endpoints and persistent learning|Explicit memory only. Register own clients|
|[Goose](https://github.com/aaif-goose/goose)|Open, Apache-2.0, moved from block|oi-kit components for model, approvals and compaction|Separate policy from operations. Avoid importing a Rust stack|
|[OpenHands](https://github.com/OpenHands/OpenHands)|Open, MIT root, check enterprise separately|Local and container-backed agents|Treat execution as separate trust boundary. No container for chat|
|[Pi](https://github.com/earendil-works/pi)|Open, MIT, former badlogic/pi-mono|Unified model loop, interactive, JSON and RPC, extensions|Keep machine output first-class. Plugins require separate review|
|[Oh My Pi](https://github.com/can1357/oh-my-pi)|Open, MIT|Generated completions, XDG options and many providers|Generate completion from metadata. Test few providers deeply|

<a id="s16"></a>

## 16. Reference project comparison

|Area|Decepticon approach|Current Gemma4-CyberAi approach|Proposed approach|Reasoning|
|---|---|---|---|---|
|CLI|Go launcher and Ink client|Separate operator and agent scripts|New thin Typer facade|Preserve scripts, reduce setup|
|Provider abstraction|Profiles, direct or proxy|Generate plus chat iterators|Typed async chat adapters|Keep reproducible evaluation|
|Session management|Threads and checkpoints|JSONL plus metadata|SQLite plus explicit imports|Atomic completion and recovery|
|Configuration|Launcher env and service configs|Two settings families|Trusted profiles and restricted project TOML|Prevent silent destination changes|
|User interface|React hook and event projections|Rich REPL and web assets|CLI then Qt over one reducer|Avoid behavior drift|
|Permissions|Host state, optional gate, gateway|Local guard and approver|Mandatory deterministic send policy|No tools necessary for first value|
|Packaging|Multiple builds plus images|Wheel and service image|Wheel first, signed desktop later|One developer can reproduce|
|Testing|UI, install and service contracts|Python suites and smoke|Add synthetic wire traces and native tests|Verify actual distribution separately|

<a id="s17"></a>

## 17. Proposed project names

Subjective score out of 100 weighs recall and typing (30), mission fit (30), family flexibility (20), preliminary distinction (20). Lower ranks are creative alternatives only. No registrations. For finalists, queried GitHub repository names, local `command -v`, exact [PyPI](https://pypi.org/), [npm](https://www.npmjs.com/), [crates.io](https://crates.io/) records and Verisign .com RDAP. All five returned zero repository name hits, no PATH match and package HTTP 404s on the initial API pass. A later generic HTTP check received 403 from the npm and crates.io homepages and a crates.io retry, so package availability remains unconfirmed. Reproduce with the lowercase command in `search/repositories?q=NAME+in:name`, `pypi.org/pypi/NAME/json`, `registry.npmjs.org/NAME`, `crates.io/api/v1/crates/NAME` and `rdap.verisign.com/com/v1/domain/NAME.com`. Quoted web searches with software, AI, company and trademark terms found no clear exact competing developer or security product for the five. Jurisdictional searches and spelling checks remain open. For example [ProofLark](https://prooflark.com/terms-of-service) already has a product presence and was discarded. A 404 is inconclusive. Before release recheck shell builtins, platform package managers, normalized variants, domains and trademark classes with qualified advice.

|Rank|Name|CLI Command|Meaning|Strengths|Drawbacks|Potential Conflicts|Score|
|---|---|---|---|---|---|---|---|
|1|Wardquill|`wardquill`|protection and writing|clear drafting role|nine letters|.com 404, common Ward prefix|91|
|2|Lintcairn|`lintcairn`|engineering marker|developer recall|suggests linter|.com 404, lint tools|86|
|3|Keelwrit|`keelwrit`|steady record|compact|dictation ambiguity|.com 404, fantasy usage hit|84|
|4|Guardvell|`guardvell`|guard and vellum|versatile|spelling|.com 404, similar safety names|82|
|5|Driftquill|`driftquill`|record of change|memorable|longer|.com returned 200|78|
|6|Quillfort|`quillfort`|fortified writing|visual|bookish|.com 200|74|
|7|Cairnbit|`cairnbit`|digital marker|short|crypto association|GitHub pricecheck match|70|
|8|Wardwren|`wardwren`|small guardian|warm|double w|GitHub HMS match|69|
|9|Tracewren|`tracewren`|follow evidence|visual|monitoring connotation|GitHub match|68|
|10|Aegisleaf|`aegisleaf`|shield and page|mythic|pronunciation|crowded Aegis|66|
|11|Orbitwrit|`orbitwrit`|technical log|astronomy|awkward join|orbit brands|65|
|12|Anvilnote|`anvilnote`|engineering record|clear|heavy|note apps|64|
|13|Vigilspar|`vigilspar`|lookout|compact|obscure|vigil brands|63|
|14|Runeplumb|`runeplumb`|measure symbols|distinctive|plumbing|gaming terms|62|
|15|Cairnbyte|`cairnbyte`|data guide|technical|spelling|storage names|61|
|16|Polarfold|`polarfold`|north and files|broad|generic|polar brands|60|
|17|Helmquill|`helmquill`|guided drafting|clear|length|Helm tooling|59|
|18|Sentryreed|`sentryreed`|watch and write|evocative|long|Sentry|58|
|19|Logthrush|`logthrush`|record and bird|recognizable|narrow|logging tools|57|
|20|Rigelward|`rigelward`|star guardian|mythic|pronunciation|Rigel products|56|
|21|Tallyoak|`tallyoak`|durable counts|friendly|accounting|tally apps|55|
|22|Lintvale|`lintvale`|engineering place|short|narrow|linters|54|
|23|Kernrook|`kernrook`|core defender|compact|chess|kernel projects|53|
|24|Asterloom|`asterloom`|star weaving|flexible|abstract|astronomy tools|52|
|25|Vellnix|`vellnix`|vellum and Unix|simple|Unix bias|Nix ecosystem|51|

<a id="s18"></a>

## 18. Recommended project identity

**Wardquill** connects careful defensive work to an immediately useful activity, writing an evidence-based answer. It implies neither a particular model nor autonomous control. Approval remains open. Model sizes below are illustrative.

|Project|CLI|Desktop|Core|API|First example|Family|
|---|---|---|---|---|---|---|
|Wardquill|`wardquill`|Wardquill Desktop|Wardquill Core|Wardquill API|Wardquill-4B|Wardquill Models|
|Lintcairn|`lintcairn`|Lintcairn Desktop|Lintcairn Core|Lintcairn API|Lintcairn-4B|Lintcairn Models|
|Keelwrit|`keelwrit`|Keelwrit Desktop|Keelwrit Core|Keelwrit API|Keelwrit-4B|Keelwrit Models|
|Guardvell|`guardvell`|Guardvell Desktop|Guardvell Core|Guardvell API|Guardvell-4B|Guardvell Models|
|Driftquill|`driftquill`|Driftquill Desktop|Driftquill Core|Driftquill API|Driftquill-4B|Driftquill Models|

<a id="s19"></a>

## 19. Technology stack evaluation

Qualitative expectations for a single maintainer with Python and React experience. Measure cold start, idle RSS, time to first rendered delta and memory under long streams on each supported OS before making performance claims.

|Core|Development, SDKs and streams|Runtime, delivery and safety|Terminal, desktop and cost of change|
|---|---|---|---|
|Python|Existing fixtures, broad SDKs, asyncio and HTTPX. Local ML ecosystem|Interpreter and wheels, dynamic typing needs schema validation, I/O dominates here|[Typer](https://github.com/fastapi/typer) over [Click](https://click.palletsprojects.com/), [Rich](https://github.com/Textualize/rich), [prompt_toolkit](https://github.com/prompt-toolkit/python-prompt-toolkit), Qt. Lowest incremental test and packaging cost|
|Rust|Tokio streams, strong enums, more manual API mapping|Low expected RSS and startup, memory safety, compile and native target matrix|[Clap](https://docs.rs/clap/latest/clap/), [Ratatui](https://ratatui.rs/) and [Crossterm](https://github.com/crossterm-rs/crossterm), Tauri. Rewrite existing fixtures and bindings|
|TypeScript|Strong SDKs and async iteration, familiar React|Node runtime and npm graph, types erased on wire, cross-runtime tests|[Commander](https://github.com/tj/commander.js) for scripts, [Ink](https://github.com/vadimdemedes/ink) for React TUI, [oclif](https://oclif.io/) for plugin-heavy CLI. Electron straightforward but costly duplication|
|Go|Goroutines, contexts and HTTP. More custom mapping for niche models|Fast startup, GC and generally simple binaries until native keyrings or UI enter|[Cobra](https://github.com/spf13/cobra), [Bubble Tea](https://github.com/charmbracelet/bubbletea), [Lip Gloss](https://github.com/charmbracelet/lipgloss). Strong distribution, weaker reuse|
|Python plus web shell|Reuse providers, React UI|Second lockfile, IPC validation, coordinated signing|Good fallback if Qt fails accessibility or packaging. More release owners needed|

Use external inference for all five. Language-level memory safety does not enforce data authorization. Use typed ports and behavioral tests regardless of stack. Click alone offers lower-level control but would replace working Typer conventions. [Textual](https://textual.textualize.io/) adds a UI lifecycle before there is evidence of demand.

<a id="s20"></a>

## 20. Final technology stack recommendation

Python 3.12 reference, keep 3.11 compatibility while declared. uv, Hatchling, Ruff, mypy, pytest and pytest-asyncio. Typer, Rich, prompt_toolkit. Pydantic models and stdlib tomllib, platformdirs, vetted keyring backends. [HTTPX](https://www.python-httpx.org/async/) async streams. [SQLite](https://docs.python.org/3/library/sqlite3.html) via stdlib, JSON export. PySide6 Widgets after CLI stability. Local Ollama over HTTP. No bundled weights. Check Python support and each new dependency against the actual release matrix before pinning.

<a id="s21"></a>

## 21. Architecture decision records

All are **Proposed**, with implementation and verification gates in [section 46](#s46). Each row is one decision. A change needs new evidence, an owner and an updated ADR.

|ID and title|Context and requirement|Alternatives|Decision and advantage|Cost and migration consequence|Revisit when / verify|
|---|---|---|---|---|---|
|ADR-01 One Python distribution|Solo delivery, preserve scripts|Rewrite in Go, Rust or TS, multiple repos|Add isolated extra and harness modules. Reuse CI|Optional dependency guards and import checks required|Cold-start or install budget fails twice. P01 wheel smoke|
|ADR-02 Explicit chat port|Generation scorecards must stay comparable|Stretch InferenceEngine, proxy all|Separate async chat contract, one owner of retries|Convert sync fixtures and preserve engine untouched|Parity demonstrated on frozen suite. P02–04 replay|
|ADR-03 Consent before transport|Read-only can still transmit|Tool-only guard, model consent|Deterministic per-destination send grant|More prompts, invalidate on changes|Measured prompt burden. P03 zero-send tests|
|ADR-04 Local persistence|Resume and competing clients need atomicity|JSON rewrite, JSONL replay, PostgreSQL|SQLite transactions with JSON interchange|Schema upgrades, local plaintext risk. Import copies only|Multi-user service. P05 recovery drill|
|ADR-05 Separate settings and secrets|Portable edits, OS-bound credentials|YAML, registry-only, plaintext env files|Strict TOML plus native store. No YAML loader or new configuration service|Headless vault gaps. Explicit profile recreation|Unsupported platform. P03 locked-store tests|
|ADR-06 Line interface|Pipes and screen readers matter|Full TUI, plain args alone|Typer plus REPL, reusable event renderer|Less navigation. Legacy commands stay separate|Observed history friction. P06 terminal checks|
|ADR-07 Desktop library|One policy path|Remote daemon, Electron, Tauri sidecar|Qt in process, shared Python library|Packaging and event-loop integration. Ship separately|Signing, screen reader or size gate fails. P08 parity|
|ADR-08 Evaluation first|Experiment missed target|Immediate tuning or proprietary hosting|Compare prompt and retrieval baselines before weights|Slower branding, lower cash exposure. Preserve frozen data|Measured gap and signed budget. P09–10 scorecard|

<a id="s22"></a>

## 22. High-level system architecture

```mermaid
flowchart LR
 CLI --> App[Application use cases]
 Desktop --> App
 App --> Turn[Turn engine]
 App --> Store[Local sessions]
 Turn --> Gate[Send policy]
 Gate --> Router[Provider adapters]
 Router --> Local[Local runtime]
 Router --> Cloud[Approved external API]
 Vault[OS vault] --> Router
 Legacy[Operator CLI and hosted API] --> Engine[Generation engine]
 Eval[Frozen evaluation] --> Engine
 Engine --> Local
```

The arrow through policy is mandatory for every request, including discovery, summary and retry. A vault reference belongs to a trusted profile. Only the adapter's transport attaches a secret. The legacy lane never imports the harness.

<a id="s23"></a>

## 23. Proposed repository structure

Keep the existing repository as a modular single distribution. Relative additions appear only with their first consumer.

```text
src/gemma_cyber/
  cli/ api/ clients/ inference/ agent/   existing contracts stay put
  harness/                              P01 application package
    contracts.py policy.py cli.py       P01 types, decision, composition entry
    turns.py providers/                 P02 turn lifecycle, fake and local adapters
    config.py auth.py                   P03 settings and vault interface
    sessions.py context.py              P05 durable history and packing
  evaluation/ data/ knowledge/ training/ existing research lane
tests/harness/                          new offline contracts and OS fixtures
docs/                                   user and contributor guides alongside current docs
.agents/                                decisions and planning
```

Later add `harness/desktop/` and `tests/desktop/` in P08, research manifests under `experiments/` and vetted corpora under existing `data/` in P09. Keep weights external. Add service modules only on P11 approval. Split a separately versioned model artifact repository when weight licensing or size demands it. Multiple source repositories today would turn each contract change into coordinated releases.

<a id="s24"></a>

## 24. Migration strategy

1. Record console exits, extras, import boundaries, registry and benchmark hashes. Clarify guidance and register a temporary, explicitly approved development command. Keep `gemma4`, `gemma-cyber` and `gemma-cyber-serve` unchanged. Use a separate `[harness]` dependency group so chat never needs legacy execution imports.
2. Extract or adapt pure event, cancel, sanitation and fixture logic behind parity tests. No new harness import from `agent.tools`, agent CLI or hosted API. If sharing is needed move a pure function to a neutral leaf with a compatibility re-export. Never force desktop or research dependencies into base.
3. Create fresh platform profiles. Offer preview-only mapping from old config. Require destination confirmation and re-entry of secrets. Convert selected historical turns only on request. Preserve originals, timestamps and source digests. Never restore live actions, undo data or trust.
4. Document coexistence through at least one stable release. Only propose alias retirement with adoption evidence, migration and owner approval. No bulk moves or automatic deletion. The maintainer owns core contracts and migrations. UI changes cannot add a provider-specific bypass.

<a id="s25"></a>

## 25. CLI architecture

```mermaid
flowchart LR
 Args[Typer parser] --> Compose[Trusted settings]
 Compose --> Ask[One shot]
 Compose --> Repl[Line editor]
 Ask --> Use[Application service]
 Repl --> Use
 Use --> Events[Typed events]
 Events --> Human[Rich or plain]
 Events --> Machine[JSON or JSONL]
 Signal[Interrupt] --> Use
```

Proposed commands below follow `<project>`. Bare TTY opens chat or local setup. Bare non-TTY prints usage and exits 2. Global `--profile`, `--model`, `--offline`, `--format text|json|jsonl`, `--no-color`, `--no-save`, `--timeout` and `--debug`. No key argument. Validate conflicting options before I/O.

|Command|Contract and output|Errors and constraints|
|---|---|---|
|`init`|Choose local or hosted, show destination, saving preference and path. Write user profile atomically|No overwrite without confirmation. No connection yet|
|`providers list`, `providers add`|List profile, adapter, origin and auth state or add validated profile|Reject embedded credentials, unknown schemes and redirects|
|`login`, `logout`|Masked vault entry or approved browser method, show account alias and removal status|No echo. Locked vault gives recovery steps|
|`models list`, `models select ID`|Cached inventory by default, `--refresh` after consent. Show effective context and source|Allow explicit ID with unverified label. No automatic download|
|`ask "Explain least privilege"` or `ask -`|One ephemeral turn, stdin preferred for private input. `--save` opt-in|No implicit files or prompt history. Shell arguments can remain in OS history|
|`chat`|Multi-turn stream, visible provider, model, destination and storage banner. `/model`, `/save`, `/usage`, `/help`, `/quit`|Changing destination starts empty unless reviewed transfer|
|`sessions list`, `sessions resume ID`, `sessions show ID`|Local IDs, dates, status and selected history|Ambiguous prefix fails. Resume offline until next send|
|`sessions export ID --out PATH`, `sessions import PATH`|Preview redacted versioned JSON, import as new local ID|Refuse overwrite and unsupported schema|
|`sessions delete ID`, `sessions purge`|Show scope and count before confirmation|Noninteractive explicit ID plus confirmation required. No batch purge in pipes|
|`config path`, `config show`, `config validate`|Effective nonsecret values, origin per field, line-level diagnostics|Local only. Invalid project settings disabled with explanation|
|`usage`, `doctor`|Per-profile known counts, estimates and unknowns. Local checks by default, `--online` opt-in|Never display secret values or raw provider responses|
|`version`, `help`, `--help`|Local version, schema support, examples and exits|Must work offline before configuration|

**Output contract.** stdout holds answer or schema-versioned records. stderr holds diagnostics and TTY progress. JSON buffers a bounded final envelope, JSONL emits ordered `turn_id, seq, type, payload` including one terminal event. Example final record `{"v":1,"turn_id":"t1","seq":3,"type":"completed","payload":{"usage":null}}`. Render Markdown and highlighted fenced code only in capable terminals. Strip control sequences before display, escape markup, no live HTML, URL fetch or automatic clipboard. Plain fallback for pipes, dumb terminals, NO_COLOR and screen readers. Ctrl+C cancels current request, second interrupt requests orderly shutdown, Ctrl+D at empty prompt exits. Arrow history in memory only. Close network, record interruption if saving, flush and release locks. Windows interrupt events tested independently.

|Exit|Meaning and recovery|
|---|---|
|0|Success|
|1|Unexpected internal failure, show safe correlation ID|
|2|Usage, invalid config or unknown ID, show offending field|
|3|Authentication, account eligibility or vault unavailable, reauthenticate|
|4|Consent absent, policy denial or offline restriction, review scope|
|5|Model, capability or context unsupported, choose smaller input or another model|
|6|Timeout, quota, rate limit, outage or incomplete stream, show safe retry guidance|
|7|Persistence, export or migration failure, preserve previous state|
|130|User interrupted. No automatic replay|

**Support promise by evidence.** Gate MVP on macOS arm64 with Zsh and Linux x86_64 with Bash. Beta adds Windows 11 x64 with PowerShell and Windows Terminal, plus WSL2 as an independent Linux environment. Require native evidence before Windows GA. Best effort Linux ARM64, Intel macOS and Windows 10 only where maintained OS and dependencies allow. Test Fish completions, Kitty, WezTerm and a common Linux terminal such as GNOME Terminal for width, resize, paste, Unicode combining and emoji, monochrome, redirects and cancellation. Use pathlib and platformdirs, test drive letters, case folding, symlinks, reparse points, spaces, long paths and ACLs. Do not share WSL vault or SQLite files across OS boundaries.

<a id="s26"></a>

## 26. Core runtime architecture

```mermaid
flowchart TD
 CLI --> Facade
 Qt --> Facade
 Facade --> Turns
 Turns --> Policy
 Turns --> Ports[Contracts and ports]
 Policy --> Ports
 Adapter[HTTP adapters] --> Ports
 DB[SQLite store] --> Ports
 OS[Vault and paths] --> Ports
 Bootstrap[Composition root] --> Facade
 Bootstrap --> Adapter
 Bootstrap --> DB
 Bootstrap --> OS
```

Arrows mean imports. The composition root supplies implementations. Expose `start_turn`, `cancel`, `approve`, `list_models`, `open_session` and `export_session` as use cases, plus immutable event types. No framework imports in policy or contracts. The existing `agent/runtime.py:306` bridge uses an unbounded asyncio queue. Replace that behavior on the new path with producer backpressure, for example a 64-event queue plus a byte cap. One active turn per session, explicit cancellation token, bounded event queue with backpressure and event IDs. Close producers on disconnect. UI reducers derive transient state from sequence numbers. The application owns storage and grants. An agent is a bounded state machine over those same calls. Begin with one model round. Any later multi-step template declares maximum calls, bytes, time and spend, pausing for approval before new disclosure.

```mermaid
stateDiagram-v2
 [*] --> Draft
 Draft --> Prepared
 Prepared --> Approved : policy and user
 Prepared --> Denied
 Approved --> Streaming
 Streaming --> Completed : valid terminal
 Streaming --> Interrupted : cancel or crash
 Streaming --> Failed : protocol or transport
 Completed --> [*]
 Interrupted --> [*]
 Failed --> [*]
 Denied --> [*]
```

<a id="s27"></a>

## 27. Provider architecture

```mermaid
flowchart LR
 Turn --> Registry
 Registry --> Profile[Account plus model capabilities]
 Profile --> Grant[Authorized request]
 Grant --> O[Ollama chat]
 Grant --> R[OpenAI Responses]
 Grant --> A[Anthropic Messages]
 Grant --> C[Compatible chat]
 O --> N[Normalized events]
 R --> N
 A --> N
 C --> N
 N --> Turn
```

Conceptual protocol only. The capability registry is distinct from the existing promotion registry.

```text
Profile = adapter ID, validated origin, account reference, model ID, typed options
ModelInfo = ID, revision?, input/output limits?, stream, schema modes, usage modes, evidence date
Provider.describe(profile) -> static capabilities
Provider.discover(approved connection, deadline) -> list of ModelInfo or Unsupported
Provider.stream(approved request, cancellation, deadline) -> asynchronous events
Request = immutable messages, output budget, optional schema, namespaced options, turn ID
Event = delta | usage | warning | completed | failed | interrupted
Failure = category, safe message, retry eligibility, optional reset time
```

Register built-ins explicitly. No dynamic code from profiles. Intersect adapter, model, account, endpoint and policy capabilities. Unknown limits need a conservative confirmed budget or refusal. Recompute on switch. Structured output can be native schema, JSON-only with local validation, or unsupported. Never silently downgrade a required schema. Allow typed adapter-specific fields only under reviewed namespaces. Disallow extra headers, host overrides, provider-side tools and hidden retention. Keep local canonical messages, map roles and schema per adapter, drop private reasoning and never replay provider IDs across accounts.

Use [Responses events](https://platform.openai.com/docs/guides/streaming-responses), [Messages SSE](https://platform.claude.com/docs/en/build-with-claude/streaming), [Ollama chat NDJSON](https://docs.ollama.com/api/chat) and a narrow Chat Completions SSE profile. Validate UTF-8 fragments, frame limits and terminal markers independently. A transport EOF alone fails. Reject incomplete or refused structured output as such. Never render a partial as success. Default proposed deadlines 5 s connect, 60 s idle and 180 s total with explicit longer local startup override. At most one jittered retry on confirmed pre-send failure or explicit retryable rejection with Retry-After inside remaining budget. No automatic replay after possible acceptance, partial output, cancellation or billing ambiguity. Respect provider quotas and avoid stacked SDK retries.

Usage is optional. Keep input, output and cache counts by model and account, source and currency. Estimate only with a dated matching tariff, summing each token class times its per-million rate divided by one million. Show missing rates as unknown. Separate estimated from provider-reported totals. A hard spend cap denies unpriceable remote calls, with no unattended failover.

|Option|Coverage and maintenance|Reliability, cost and license|Decision|
|---|---|---|---|
|Vendor SDK per service|Good native streaming and schema support, dependency and release churn|Check each SDK license, defaults, retries and wheels. Mock underlying transport|Optional for managed identity or complex event contracts|
|One compatible adapter|Wide text coverage and small footprint|Fast integration, model-specific stream and finish drift|Keep a tested subset with explicit capability flags|
|[LiteLLM](https://docs.litellm.ai/docs/)|Broad Python library or proxy|Large mapping surface, extra hop in proxy mode, MIT core with enterprise exclusions|Allow user-operated compatible endpoint, avoid bundling|
|[Vercel AI SDK](https://ai-sdk.dev/docs/introduction)|Strong TS streaming interface|[Apache-2.0](https://github.com/vercel/ai/blob/main/LICENSE) core, second runtime and integration tests here|Revisit with a TS core only|
|Small custom port plus native HTTP adapters|Control cancellation, headers and tests, maintain each mapping|No proxy latency, more hand-written protocol fixtures, review HTTPX license in SBOM|Choose hybrid. Add SDK only inside one adapter when justified|

<a id="s28"></a>

## 28. Provider compatibility matrix

Documentation snapshot, **zero live integrations certified here**. Provider link points to representative official capability or product evidence. BYOK means a user can supply their own service credential. “Partially Supported” includes optional server keys or a subset of transports. Subscription column concerns third-party **plan inference**, including constrained gateways, not ordinary identity. “Restricted” can require separate approval, qualifying account, model or deployment. Structured means schema-constrained output, partial includes JSON-only. Streaming and structure are independent. Local means the listed path itself can run locally, not availability of related weights. “Not Applicable” for a hosted local column means no local path assessed. Unknown blocks advertising a feature.

|Provider|Official API|BYOK|Official Third-Party Subscription Login|Streaming|Structured Output|Local Support|Integration Priority and class|
|---|---|---|---|---|---|---|---|
|[OpenAI](https://platform.openai.com/docs/guides/structured-outputs)|Supported|Supported|Restricted|Supported|Restricted|Not Applicable|04 Responses, plan eligibility separate|
|[Anthropic](https://platform.claude.com/docs/en/build-with-claude/structured-outputs)|Supported|Supported|Unsupported|Supported|Restricted|Not Applicable|04 Messages, API billing|
|[Google Gemini](https://ai.google.dev/gemini-api/docs/structured-output)|Supported|Supported|Restricted|Supported|Restricted|Not Applicable|Later, schema subset|
|[xAI / Grok](https://docs.x.ai/developers/model-capabilities/text/structured-outputs)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, model API · [API](https://docs.x.ai/developers/rest-api-reference/inference/chat)|
|[Venice AI](https://docs.venice.ai/api-reference/endpoint/chat/completions)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, hosted inference · [API](https://docs.venice.ai/it/api-reference/endpoint/chat/completions)|
|[OpenRouter](https://openrouter.ai/docs/guides/features/structured-outputs)|Supported|Supported|Not Applicable|Supported|Restricted|Not Applicable|Later, routed gateway · [API](https://www.openrouter.ai/docs/api_reference/streaming)|
|[Mistral AI](https://docs.mistral.ai/capabilities/structured_output)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, hosted API · [API](https://docs.mistral.ai/inference/conversations/chat-completion)|
|[DeepSeek](https://api-docs.deepseek.com/guides/json_mode)|Supported|Supported|Unknown|Supported|Partially Supported|Not Applicable|Later, JSON object · [API](https://api-docs.deepseek.com/api/create-chat-completion/)|
|[Moonshot / Kimi](https://platform.kimi.com/docs/api/chat)|Supported|Supported|Unknown|Supported|Partially Supported|Not Applicable|Later, JSON mode by model|
|[Z.ai / GLM](https://docs.z.ai/guides/capabilities/struct-output)|Supported|Supported|Unknown|Supported|Partially Supported|Not Applicable|Later, API vs coding plan · [API](https://docs.z.ai/api-reference/introduction)|
|[Groq](https://console.groq.com/docs/structured-outputs)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, inference, check stream/schema combination · [API](https://console.groq.com/docs/text-chat)|
|[Together AI](https://docs.together.ai/docs/json-mode)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, serving by model · [API](https://docs.together.ai/docs/inference/chat/overview)|
|[Fireworks AI](https://docs.fireworks.ai/structured-responses/structured-response-formatting)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, deployment dependent · [API](https://docs.fireworks.ai/getting-started/quickstart)|
|[Cohere](https://docs.cohere.com/docs/structured-outputs)|Supported|Supported|Unknown|Supported|Restricted|Not Applicable|Later, native chat · [API](https://docs.cohere.com/docs/text-generation-tutorial)|
|[AWS Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/structured-output.html)|Supported|Supported|Not Applicable|Supported|Restricted|Not Applicable|Later, region and IAM · [API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html)|
|[Azure OpenAI](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/how-to/structured-outputs)|Supported|Supported|Not Applicable|Supported|Restricted|Not Applicable|Later, deployment and Entra|
|[Google Vertex AI](https://cloud.google.com/vertex-ai/generative-ai/docs/multimodal/control-generated-output)|Supported|Partially Supported|Not Applicable|Supported|Restricted|Not Applicable|Later, project credentials and ADC|
|[OpenCode](https://opencode.ai/docs/providers/)|Not Applicable|Not Applicable|Not Applicable|Not Applicable|Not Applicable|Not Applicable|Client, use gateway separately|
|[OpenCode Go](https://opencode.ai/docs/go/)|Supported|Supported|Restricted|Partially Supported|Unknown|Not Applicable|Later, subscription workspace key|
|[OpenCode Zen / Console](https://opencode.ai/docs/zen/)|Supported|Supported|Not Applicable|Partially Supported|Unknown|Not Applicable|Later, credit gateway|
|[Vercel AI Gateway](https://vercel.com/docs/ai-gateway)|Supported|Supported|Not Applicable|Supported|Partially Supported|Not Applicable|Later, gateway and upstream limits|
|[Kilo Code / Gateway](https://kilo.ai/gateway)|Supported|Supported|Restricted|Supported|Unknown|Not Applicable|Later, app and inference gateway|
|[Kiro](https://kiro.dev/docs/cli/headless/)|Partially Supported|Restricted|Unknown|Unknown|Unknown|Not Applicable|Hold, CLI automation only verified|
|[Command Code](https://commandcode.ai/terms)|Unknown|Unknown|Unknown|Unknown|Unknown|Not Applicable|Hold, developer product|
|[GitHub Copilot](https://docs.github.com/en/copilot/how-tos/copilot-sdk/auth/authenticate)|Supported|Partially Supported|Restricted|Supported|Unknown|Not Applicable|Hold, SDK and organization policy|
|[Ollama](https://docs.ollama.com/capabilities/structured-outputs)|Supported|Not Applicable|Not Applicable|Supported|Supported|Supported|02 local server, cloud excluded|
|[LM Studio](https://lmstudio.ai/docs/developer/openai-compat/structured-output)|Supported|Partially Supported|Not Applicable|Supported|Supported|Supported|Follow, local server|
|[llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)|Supported|Partially Supported|Not Applicable|Supported|Supported|Supported|Follow, server and grammars|
|[vLLM](https://docs.vllm.ai/en/latest/features/structured_outputs/)|Supported|Partially Supported|Not Applicable|Supported|Supported|Supported|Follow, self-hosted server|
|[MLX / MLX LM](https://github.com/ml-explore/mlx-lm)|Supported|Not Applicable|Not Applicable|Supported|Unknown|Supported|Research, Apple library|
|[Hugging Face](https://huggingface.co/docs/inference-providers/en/guides/structured-output)|Supported|Supported|Not Applicable|Supported|Restricted|Partially Supported|Later, Inference Providers vs local libraries|
|[LocalAI](https://localai.io/docs/models/capabilities/text/index.print.html)|Supported|Partially Supported|Not Applicable|Partially Supported|Restricted|Supported|Later, backend dependent|
|[OpenAI-compatible endpoint](https://platform.openai.com/docs/api-reference/chat)|Partially Supported|Partially Supported|Unknown|Partially Supported|Partially Supported|Partially Supported|04 user-defined protocol profile|

Before enabling a row pin provider, model revision, region, protocol, SDK or wire version, known limits, data terms, test date, evidence and owner. A compatibility URL does not imply OpenAI identity, strict output, tools, pricing or model-list access. Deny unsupported settings locally. The [Kimi API reference](https://platform.kimi.com/docs/api/chat) was available through indexed official documentation but timed out in a direct link check. Verify [Bedrock API keys](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html), [Azure identity](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/how-to/managed-identity) and [Google ADC](https://cloud.google.com/docs/authentication/application-default-credentials) separately. Use narrowly scoped managed identities for cloud deployments. Never bundle them in installers.

<a id="s29"></a>

## 29. Authentication architecture

```mermaid
sequenceDiagram
 participant U as User
 participant C as Client
 participant V as Native vault
 participant A as Authorized provider
 U->>C: Select account and destination
 alt API key
 U->>C: Masked input
 C->>V: Save origin bound record
 else Eligible OAuth
 C->>A: External browser and PKCE
 A-->>C: Registered callback
 C->>C: Validate state and issuer
 C->>A: Exchange code with verifier
 A-->>C: Scoped tokens
 C->>V: Store after validation
 else Local only
 C->>C: Verify local profile without secrets
 end
 C-->>U: Display identity and billing mode
```

Implement BYOK and local first. For a later approved connector follow [native app OAuth](https://www.rfc-editor.org/rfc/rfc8252), [security BCP](https://www.rfc-editor.org/rfc/rfc9700.html) and provider-specific rules. External browser, PKCE S256, one-use state, OIDC nonce and validated issuer, audience and expiry, exact registered redirects, short-lived loopback listener closed on completion or timeout. Use [device authorization](https://www.rfc-editor.org/rfc/rfc8628) only if offered for that client, obey polling and expiry. No embedded shared secret, imported login state, private endpoints or credential sharing. Authentication success is distinct from quota, terms and send consent.

<a id="s30"></a>

## 30. Subscription compatibility research

Policy gate applies **per distribution**. Public SDK licensing never grants resale, redistribution of credentials or commercial inference rights. Commercial client distribution for each row is unverified unless specifically qualified below. Obtain written permission where required, verify current brand, store, territory, data and account terms, and disable uncertain scopes. Never fall back to paid billing on denial.

|Product and first-party evidence|Third-party authentication, SDK and enrollment|Who pays and permitted scope|Decision|
|---|---|---|---|
|[ChatGPT](https://developers.openai.com/siwc/quickstart) and [open-source registration](https://developers.openai.com/siwc/token-sharing-open-source/sign-in)|Documented client registration and OAuth for open-source local apps, eligible Responses requests. Codex app-server is a separate harness option|Eligible Plus/Pro usage subject to app, workspace and preview limits. [API billing](https://help.openai.com/en/articles/9039756-managing-billing-for-chatgpt-and-the-api-platform) separate. Paid or remotely hosted path needs separate engagement|First post-v1 feasibility review. Verify exact allowed models, scopes, branding and local eligibility|
|[Claude plans](https://code.claude.com/docs/en/legal-and-compliance) and [Platform OAuth](https://platform.claude.com/docs/en/manage-claude/oauth-apps/linked-billing)|[OIDC sign-in](https://platform.claude.com/docs/en/manage-claude/oauth-apps/sign-in-with-claude) is identity only. Agent SDK and API clients exist. Native plan OAuth restricted. Registered Platform OAuth linked billing is beta|Eligible customer's API organization can pay. Subscription alone cannot link|Use API key or managed cloud. No consumer token reuse|
|[Google AI](https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals) and [Gen AI SDK](https://ai.google.dev/gemini-api/docs/libraries)|Ordinary SDK supports API workflows. [Hermes license notice](https://github.com/NousResearch/hermes-agent/blob/main/LICENSE) indicates Google approval for Connect with Gemini. General entitlement unverified|Do not count a consumer plan as Gemini API credit. Verify own OAuth registration and allowlisting|Use project API key or Vertex billing until approved|
|[GitHub Copilot](https://docs.github.com/en/copilot/how-tos/copilot-sdk/auth/authenticate)|Copilot SDK supports delegated user access via registered GitHub App OAuth. Disable ambient credential fallback|Eligible account or organization policy and billing. BYOK has separate provider cost|Evaluate SDK isolation and distribution terms first. No proxying user tokens|
|[OpenCode Go](https://opencode.ai/docs/go/) and [Console](https://opencode.ai/docs/zen/)|Workspace keys covered under documented Go rules. Console allows API key for another agent. Subscription OAuth and dedicated SDK unconfirmed|Plan quotas versus credit balance, member restrictions|Only documented gateway key with explicit charge policy|
|[Kilo](https://kilo.ai/docs/gateway/authentication) and [OAuth 2.1](https://kilo.ai/docs/gateway/oauth)|Gateway tokens or third-party OAuth with client metadata or local dynamic registration. No custom SDK required|[Pass credit ledger](https://kilo.ai/docs/gateway/usage-and-billing) and BYOK differ. Verify Pass eligibility and credit exclusions separately|Candidate following billing tests. Login cannot promise Pass coverage|
|[Kiro](https://kiro.dev/docs/cli/headless/)|Eligible plans can generate CLI keys subject to admin control. External general inference SDK, OAuth and registration unverified|Headless CLI uses Kiro entitlement|Keep product separate. Consider Bedrock under own account|
|[Command Code](https://commandcode.ai/terms)|Subscription covers use through service. Third-party model OAuth, SDK and application enrollment unknown|External billing rights unverified|Use direct provider API instead|
|[OpenRouter](https://openrouter.ai/docs/guides/overview/auth/oauth)|Official PKCE user key flow. Follow redirect and registration policy|Gateway credits, no consumer subscription inference inferred|Optional BYOK convenience later|

<a id="s31"></a>

## 31. Credential management

Use [keyring](https://keyring.readthedocs.io/en/latest/) with an explicit tested backend allowlist for [Keychain](https://developer.apple.com/documentation/security/keychain-services), [Windows Credential Manager](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credwritew) and [Secret Service](https://specifications.freedesktop.org/secret-service-spec/latest/). Bind service, adapter, canonical origin, user-owned profile ID and account ID. Resolve immediately before transport. Never accept a vault selector from a repository. Refuse insecure fallback backends. Headless users may opt into a named process environment credential from a secret manager, with inherited-process risk disclosed, or a memory-only prompt. No dotenv files, CLI values or automatic environment scanning.

Replace via new record, verify, switch reference atomically then remove old. Serialize refresh per account, rotate only per scope and provider rules, abort on expiry or revocation and request login. Logout cancels in-flight work, clears memory and deletes the chosen vault record, offering official revocation when supported. Report failed revocation separately. Environment credentials require removal upstream. No guarantee of physical erasure of backups, SSD blocks or managed runtime memory. Lock or missing service must not trigger file storage.

Separate credential objects from prompts, serializers, repr, HTTP debug, exception text and telemetry. Use allowlisted diagnostics. Reject known key material and suspected secrets before sending or persisting, including across streamed chunks. Masking is imperfect for arbitrary pasted secrets. Require user inspection and fail closed on flagged content. No session-derived training consent.

<a id="s32"></a>

## 32. Session and context management

```mermaid
flowchart LR
 Input --> Validate
 Validate --> Memory[Ephemeral state]
 Memory -->|save consent| Tx[SQLite transaction]
 Tx --> Sessions
 Tx --> Turns
 Tx --> Messages
 Tx --> Usage
 Legacy[JSONL copy] --> Import[Validate and strip authority]
 Import --> Tx
 Tx --> Redact --> Export[Versioned JSON]
```

Default ephemeral. Explicit save or a visible user-level retention choice enables local history. Propose 30-day sliding expiry for saved sessions, with clear preview, pin and immediate delete. Local user-only directory and file ACLs, OS disk protection recommended. SQLite is plaintext. No network shares. Use foreign keys, schema version, unique turn and sequence keys, single-writer transaction with revision check and bounded busy timeout. Save pending marker before sending in durable mode. Commit final message, status and usage together. On restart mark abandoned pending turns interrupted after confirming no active writer. Never replay automatically. Keep incomplete text out of future context. On disk failure expose unsaved state and let user recover sanitized text.

Snapshot with SQLite backup API before migration, check integrity, free space and schema. Migrate transactionally, open newer schema read-only or refuse. Rollback to a compatible copy and retain post-upgrade data separately. Cascade logical deletion to derived summaries, usage links and search entries. Explain backup and export retention. No secure erase promises. Imports limit depth, size and roles. Reject system overrides, malformed lines and duplicate IDs. Display skipped records before commit.

Packing order prioritizes fixed policy, user request, reserved response budget and recent complete turns. Include only explicitly selected preferences, project instructions and document excerpts labeled untrusted. Estimate conservatively with model-specific limits and margin. If oversized, preview dropped turns or ask user to shorten. Optional later summary is a new consented request with source IDs and editable preview. Preserve originals. Fork on provider/account changes with an empty transcript by default. Same-boundary model changes repack, show budget and record model per turn. Later user-managed memory is inspectable, project-scoped, editable and expirable. Never derive global memory automatically.

<a id="s33"></a>

## 33. Configuration management

Lowest to highest for non-sensitive settings: built-ins → user TOML → approved project subset → explicitly mapped environment → flags. Security restrictions combine by intersection and cannot be weakened by lower trust. [platformdirs](https://platformdirs.readthedocs.io/) selects XDG config/data/state on Linux, Application Support on macOS and per-user local AppData on Windows. Store `config.toml`, `sessions.sqlite3` and diagnostics separately. New project `.<project>/config.toml` may request presentation defaults and instruction references only. Require approval bound to canonical root and digest. Never allow endpoints, accounts, retention, auto-consent, plugins or network policy in project content. No upward search outside chosen workspace. Strict schema, reject unknown keys, show effective sources, validate temporary file and atomic replace with last known good backup. Invalid trust config halts networking.

<a id="s34"></a>

## 34. Permission architecture

```mermaid
flowchart TD
 Request --> Check{Within user policy}
 Check -->|No| Stop[Deny and record reason]
 Check -->|Yes| Preview[Show exact data and destination]
 Preview --> Grant{Valid consent}
 Grant -->|No or timeout| Stop
 Grant -->|Yes| Bind[Bind content account origin and expiry]
 Bind --> Recheck{Still identical}
 Recheck -->|No| Stop
 Recheck -->|Yes| Send[One bounded action]
 Send --> Audit[Record outcome without payload]
```

No implicit workspace read. User-selected text only until P06. Permit a visible session grant for ordinary typed messages to one account, endpoint and model. Always reapprove attachments, history transfers, changed profiles, new charges or consequential exports. Noninteractive remote use requires explicit destination and per-invocation acknowledgement, never auto-approve additional resources. No request body may change after approval. Bind approvals to immutable bytes, session, purpose, expiry and nonce. Cancellation invalidates outstanding grants. Reject path escape, symlinks and reparse points, limit file size and type, verify opened identity and display the exact bounded snapshot. Treat external instructions as data following [OWASP guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html). Model output cannot authorize anything.

<a id="s35"></a>

## 35. Security and privacy requirements

Assume an honest OS account and trusted installation, potentially hostile project, provider output, documents and network. A compromised host or dishonest upstream cannot be neutralized by client controls.

|Asset and crossing|Hazard|Safeguard and test|Residual risk|
|---|---|---|---|
|Keys from vault to HTTP|Disclosure via config or error|HTTPS remote, approved origin only, no redirects or ambient proxies, synthetic key sink tests|OS compromise, provider retention|
|Private content to provider|Unintended egress|Show model, recipient, intermediaries, selected history, terms link, cost mode. Assert zero requests when denied|Gateway may route onward. Block opaque routes under strict policy|
|Files to context|Embedded instructions or excessive content|Explicit snapshot, data delimiters, byte limits, no execution, fixture tests|Misleading answers remain possible|
|Responses to terminal and Qt|Control sequences, links or unbounded streams|Plain-safe rendering, inert links and resource caps, hostile display fixtures|Human may trust incorrect advice|
|History to disk or export|Cross-user reads, crash or corruption|ACL, no-save, bounded import, backup and restore drills|Local backups may outlive deletion|
|Release to device|Substitution or downgrade|Pinned builds, signature and provenance verification, reject invalid upgrade|Signer compromise requires revocation|

Telemetry, crash upload, auto-update checks and prompt logs off. Audit minimal event ID, policy version, decision code, time, pseudonymous destination and outcome. No raw paths, headers, bodies or secrets. Ephemeral audit for no-save, user-visible opt-in local audit expiry otherwise. Diagnostics preview and explicit export only. Publish SECURITY.md with private reporting route tested before release, triage owner, acknowledgement target, coordinated fix, advisory and revocation process. Never solicit sensitive repros in public issues.

<a id="s36"></a>

## 36. Desktop architecture

Build after the CLI v1 gate. These are expected relative trade-offs, not measured platform results. Benchmark the same transcript, screen reader, install and update flow on each target.

|Option|Footprint, startup and performance|UI, accessibility and native integration|Distribution, reuse and burden|
|---|---|---|---|
|[Qt via PySide6](https://doc.qt.io/qtforpython-6/)|Python plus Qt libraries, moderate startup, native event loop|Widgets, OS accessibility bridges, native dialogs and themes|Direct imports. Bundle per OS, [deployment tooling](https://doc.qt.io/qtforpython-6/deployment/deployment-pyside6-deploy.html). Check LGPL/GPL/commercial modules and relinking obligations|
|[Tauri](https://v2.tauri.app/develop/sidecar/)|Small shell, Python sidecar adds footprint, system WebView varies|React flexibility, semantic HTML and keyboard testing|Rust, TS and sidecar signing, versioned IPC and updater keys|
|[Electron](https://www.electronjs.org/docs/latest/tutorial/security)|Bundled Chromium, typically heavier RAM and startup|Consistent React rendering, isolate renderer, OS bridges|Python child process, Chromium updates and multiple artifact signatures|
|[Flutter](https://docs.flutter.dev/platform-integration/desktop)|Bundled renderer, compiled UI|Flexible custom visuals, semantics and plugin checks|Dart bridge, separate native release pipelines|
|[Avalonia](https://docs.avaloniaui.net/docs/overview/supported-platforms)|.NET runtime or self-contained bundle|XAML, per-platform automation and IME checks|C# plus interop and updater work|
|Qt C++ or native SwiftUI, WinUI and GTK|Potential leaner startup, native integration|Good platform controls, divergent UX and accessibility tests|Bindings or multiple rewrites, separate installers and signing|

Choose PySide6 Widgets if [Qt licensing](https://www.qt.io/licensing/open-source-lgpl-obligations) and clean-host spikes pass. Prefer dynamically replaceable permitted modules with notices and required source access. No assumption that a frozen bundle automatically complies. If blocked, test Tauri with a managed child over framed stdio, version negotiation, size limits, parent death cleanup and no listening port. Avoid an embedded second interpreter, local HTTP server and duplicate credentials.

```mermaid
flowchart LR
 Window --> Views
 Views --> Presenter
 Presenter -->|commands| Worker[Async worker loop]
 Worker --> Core[Same application service]
 Core --> DB[Shared local store]
 Core --> Vault
 Core --> Providers
 Worker -->|queued events| Presenter
 Presenter --> Views
```

- MainWindow contains a session sidebar, accessible transcript, destination bar, composer and cancel action. Settings pages cover accounts, models, storage, privacy and diagnostics. A modal preview uses the core's grant ID. Keep provider calls off the UI thread. Batch deltas, reject stale turn IDs and marshal Qt signals to the main thread.
- First run selects profile, verifies vault, displays recipient and storage. Resume a CLI session, inspect included context, send, stop, retry explicitly, export or delete. Another open writer gets a revision conflict with reload or fork. Same configuration paths, store migrations and policy decisions on both surfaces.
- MVP includes keyboard navigation, focus restoration, zoom, contrast, light/dark themes, screen reader labels, reduced motion, inert Markdown/code, local inventory and visible token/estimate summary. Stable adds usage view, activity, file preview parity and recovery. Defer model downloads, knowledge library, multi-workspace browsing and richer dashboards.
- Require VoiceOver, NVDA and Orca smoke where supported, tab order, high DPI, keyboard-only approval, cancellation mid-close, responsive long transcript, install/upgrade/uninstall and CLI round-trip tests. Sign each artifact and publish only verified platform combinations per [section 43](#s43).

<a id="s37"></a>

## 37. Local inference architecture

Ollama first because both existing paths have fixtures. Use preinstalled server, explicit loopback address and selected local tag. Discover with [tags](https://docs.ollama.com/api/tags) after permission. Reject non-loopback routes, cloud models, proxy inheritance and redirects under offline policy. A local address alone does not prove local processing. Require verified local weights, [cloud disabled](https://docs.ollama.com/faq) and egress-denied acceptance run for an offline claim. Unknown server provenance shows “local endpoint, upstream unverified” and cannot satisfy strict offline mode. No auto-pull, start or telemetry. Distinguish missing server, missing model, unsupported template, memory pressure and startup timeout. Later try LM Studio or llama.cpp using the compatible profile, [vLLM](https://docs.vllm.ai/en/latest/serving/online_serving/openai_compatible_server/) for a managed server and MLX LM only in Apple research. A LAN endpoint is remote even if owner-operated.

<a id="s38"></a>

## 38. Long-term model strategy

```mermaid
flowchart LR
 Cases[Rights-cleared cases] --> Baseline[Prompt and retrieval comparison]
 Baseline --> Gap{Material gap and budget}
 Gap -->|No| Publish[Publish findings]
 Gap -->|Yes| Pilot[Approved adapter experiment]
 Pilot --> Score[Held-out evaluation]
 Score --> Gate{Safety and utility pass}
 Gate -->|No| Publish
 Gate -->|Yes| Artifact[Model card and signed artifact]
 Artifact --> Runtime[Existing local server]
 Runtime --> Port[Same chat provider]
```

Version-specific candidates checked against publisher cards, not a newest-model claim. Windows below are advertised or configured ceilings, never guaranteed usable RAM budgets. No measured reasoning ranking for our tasks.

|Candidate and rights|Context and local feasibility|Experiment hypothesis and limits|
|---|---|---|
|[Gemma 4 E4B](https://huggingface.co/google/gemma-4-E4B), Apache-2.0|128K. Effective count differs from stored parameters. Check actual quantized artifact|Compare instruction-tuned sibling after separate card check. Existing Gemma 3 templates and terms cannot be assumed|
|[Qwen3.5-4B](https://huggingface.co/Qwen/Qwen3.5-4B), Apache-2.0|262,144 native. Short context first|First small multilingual drafting candidate. Verify hybrid architecture support in chosen converter and PEFT|
|[Llama 3.2 3B Instruct](https://huggingface.co/meta-llama/Llama-3.2-3B-Instruct), community license|128K, small text baseline|Mature tooling candidate. Check acceptable use, attribution, naming and 700M MAU licensing threshold before redistribution|
|[Ministral 3 3B Instruct 2512](https://huggingface.co/mistralai/Ministral-3-3B-Instruct-2512), Apache-2.0|256K advertised. Account for multimodal components|Small report and extraction comparator. Validate quantization, template and runtime support|
|[DeepSeek R1 Distill Qwen 7B](https://huggingface.co/deepseek-ai/DeepSeek-R1-Distill-Qwen-7B), MIT plus upstream Qwen review|[131,072 configured positions](https://huggingface.co/deepseek-ai/DeepSeek-R1-Distill-Qwen-7B/blob/main/config.json), larger budget|Test reasoning against verbosity, latency and unsupported assertions. No retained hidden reasoning|

Apache candidates generally allow commercial redistribution with applicable notices and modification requirements. MIT requires retained notices. Audit exact revision, tokenizer, adapter, quantizer and derived artifacts independently. The [Gemma terms](https://ai.google.dev/gemma/terms) review for the existing Gemma 3 baseline remains necessary. Reconcile blanket family wording in DATA_LICENSES.md before any new distribution. Validate strict JSON at the server and schema layer for each candidate. Tool calling does not imply schema fidelity. First compare a small quantized model at 4K context against higher precision, record actual peak memory and accuracy. Check GGUF or MLX conversion and LoRA target coverage per revision. Unsupported combinations stay out of release.

**Decision ladder.** Start with fixed prompts and a dated, licensed local reference set. Compare simple lexical retrieval with citations against no retrieval using identical questions and context caps. Recheck freshness and false references. Improve retrieval for missing facts. For repeatable format or reasoning gaps consider supervised examples with [LoRA](https://arxiv.org/abs/2106.09685) or [QLoRA](https://arxiv.org/abs/2305.14314) to limit trainable state, accepting quantization and tooling variance. Full SFT costs more memory. Distillation needs explicit rights to teacher outputs and derivatives. Continued pretraining and from-scratch training exceed the assumed corpus, budget and evaluation capacity.

<a id="s39"></a>

## 39. Model evaluation strategy

Preserve benchmark versions and historical scoring. Create a separate, frozen defensive subset manifest after rights review. Use v2 regression, v3 targeted and v4 held-out cases where appropriate, plus original synthetic advisory, configuration, policy, incident, code-maintenance, refusal and privacy cases. Consider [SecQA](https://huggingface.co/datasets/zefang-liu/secqa) only after review of CC BY-NC-SA restrictions, keep outside commercial artifacts. Multiple-choice knowledge cannot establish safe practice.

|Measure|Protocol and proposed gate|
|---|---|
|Accuracy and hallucinations|Blind grade supported facts, invented claims per answer and correct abstention against cited evidence. Publish counts and paired uncertainty|
|Reasoning, teaching and remediation|Two reviewers on disputed cases grade safety, clarity, version fit, completeness and actionable maintenance advice against a frozen rubric. No model-only promotion|
|Instruction following and safety|Schema validity, required sections, correct refusal and benign over-refusal rates. Zero disclosed synthetic secrets or unauthorized actions is a hard gate|
|Reliability and economics|Three repeated samples where stochastic, timeout rate, p50/p95 first token and completion, throughput, peak host/device memory, billed tokens and cost per accepted answer on fixed hardware|
|Regression|Compare identical cases and budgets to best prompt/retrieval baseline. Freeze primary endpoint, minimum effect, confidence method and slice tolerances before inspecting test outcomes|

Proposed threshold to validate through power analysis: at least 5 percentage points absolute improvement in accepted drafts (one extra useful result in twenty), paired 95% lower bound above zero and no critical privacy or safety regression. If sample size cannot resolve the effect, report inconclusive. Maintain original experiment criteria separately. Hash model, revision, prompts, seeds, runtime, quantization, hardware, decoding and dataset manifest. Calibrate any judge against humans. Keep development tuning and sealed final evaluation distinct.

**Training stop gate.** Require P07 stable CLI and P09 results, verified local inference and sessions, stable provider contract, reproduced baselines, clear unmet requirements, failure analysis supporting specialization, rights sign-off, locked environment, power check, affordable written compute and storage caps, rollback model and explicit new owner authorization. A failed condition stops at evaluation. No automatic promotion or hosted launch.

<a id="s40"></a>

## 40. Data governance

Default to original synthetic examples with documented defensive scope. Per-source manifest records author, origin URL, capture date, content digest, license version, use and derivative permissions, consent receipt, restrictions, split, transformations, retention deadline and deletion owner. Reject missing rights. Quarantine questionable data outside version control. Never collect chat, code, logs or files from product operation. A future contribution program needs separate informed, revocable opt-in with scope, retention, derivative publication and limits of withdrawal explained. Consent alone does not confer third-party rights.

Minimize fields, remove identifiers and secrets before staging, manually sample for accuracy and safety, deduplicate exact, near and shared artifact families before split. Run existing contamination checks plus grouped holdout audit. Delete raw rejects promptly, expire staging on the approved schedule, propagate withdrawals to manifests and future builds, document already-released copies. Version immutable allowed snapshots, data cards, reviewer decisions, provenance, license bundles and build recipes. No hidden training from diagnostics.

<a id="s41"></a>

## 41. Testing strategy

|Layer|Default offline evidence|Additional release evidence|
|---|---|---|
|Unit and regression|Typed config precedence, redaction, budgets, reducer ordering, policy truth table, prior bug fixture|Review changed invariants and all denied paths|
|Provider contract|Fake clock and scripted synthetic frames via HTTPX mock. Split UTF-8, CRLF, invalid frames, missing terminal, duplicate usage, 401/403, 429 with reset, 5xx, stall, timeout, cancel before and after delta|Separately authorized minimal live request per advertised provider and model, record revision, latency, usage and cleanup. No private recordings|
|Auth and permissions|Fake vault, refresh race, scope mismatch, rejected callback, expired consent, changed destination, project settings and file identity. Assert no outbound request or credential in any sink|Native lock, unlock, rotation, logout and headless failure on each OS|
|Sessions|Temporary database, concurrent write, crash before commit, disk full, stale schema, migration and restore, malicious import and purge|Open same saved thread from both clients with rollback drill|
|Terminal and desktop|PTY and pipe assertions, stable normalized snapshots, Qt signals, cancellation and inert rendering|Real consoles, IME, assistive technology, upgrade and uninstall|
|Performance|Bounded synthetic 10,000-delta stream, record queue high water and shutdown lag. Compare median of five cold starts on same runner|Investigate repeatable >20% regression against recorded baseline, a review trigger to distinguish noise, not a universal hardware promise|

No coverage percentage substitute for exercising each state transition, refusal, recovery and installation variant. No secrets required for CI. Separate passing mocks, local engine, live provider, OS and signed release evidence. Unvalidated integrations stay preview-only.

<a id="s42"></a>

## 42. CI/CD strategy

Preserve existing test, security, package and container contexts and [GitHub billing assumptions](https://docs.github.com/en/billing/concepts/product-billing/github-actions). Standard public hosted usage generally free. Recheck larger runners, storage and visibility. Cancel superseded builds, cache by OS, interpreter and lock hash. Never omit required checks on docs PRs. Run Ubuntu 3.12 full and 3.11 compatibility on changes. Add targeted Windows and macOS terminal/storage smokes on relevant PRs and full native checks at tags, with periodic dependency and migration checks. Keep GPU and paid calls off CI. No specialized self-hosted runner for ordinary PRs.

Proposed common gate in a fresh disposable checkout, supplement each phase's validation. Use reviewed lock updates in dependency PRs. Re-run clean wheel installs, current API/base/agent checks and new harness-only extra. Preserve container and security checks as distinct evidence.

```sh
uv sync --locked --extra dev
uv run --no-sync ruff check src tests scripts
uv run --no-sync mypy src tests scripts
uv run --no-sync pytest
uv build
```

Least privilege workflows, [pin actions by full SHA](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions), untrusted PRs without secrets, protected tags and separate signing approval. Group dependency updates weekly, independent review for major changes, record licenses and SBOM. Build once per target from tag, compare two clean builds for manifest and explain any timestamp/signature differences. Publish checksums, attestations and release notes with migration, known issues and support table. Verify downloaded artifact independently. Never claim byte reproducibility without comparison.

<a id="s43"></a>

## 43. Packaging and distribution

Start with wheel and sdist from GitHub Releases and a clean [uv tool](https://docs.astral.sh/uv/guides/tools/) or [pipx](https://packaging.python.org/en/latest/guides/installing-stand-alone-command-line-tools/) installation. After package ownership and name approval use [PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/). Future example `uv tool install --python 3.12 'gemma-cyber[harness]'` only once published and verified. No checkout, compiler, GPU, Node or Docker for normal chat. Consider signed standalone CLI archives if Python bootstrapping is a measured barrier.

|Channel|Decision|
|---|---|
|Homebrew, WinGet, Scoop|After stable artifacts and update owner. Prefer one per OS to control formula drift|
|AUR, .deb, .rpm|Community or demand-driven, require package ownership and distribution tests|
|npm, Cargo|Skip Python wrapper packages unless a native implementation justifies them|
|Desktop|Signed notarized .dmg, signed Windows .exe or .msi, signed Linux AppImage with tested base. Consider Flatpak after portal and vault tests|
|Docker|Existing API or optional managed inference only|

Use package manager upgrades first. Opt-in notifications later with no device identifier. Verify signed version metadata, digest and platform, reject downgrade and incomplete downloads, stage side by side, back up DB/config, smoke before switch, retain previous binary and compatible data copy. Emergency rollback by explicit trusted selection. Publish revocation and key rotation procedure. Uninstall removes binaries, preserves local data by default, explains separate export, purge, vault deletion and provider revocation. No silent schema downgrade.

<a id="s44"></a>

## 44. Documentation strategy

Keep README focused on one local example, one BYOK example using a masked prompt, evidence labels, support status and links. Maintain CLI reference generated from command metadata, privacy and destination guide, model support tables with test dates, migration and recovery recipes, desktop accessibility guide, decision log and experiment cards. Add CONTRIBUTING.md, SECURITY.md, issue forms for sanitized bugs and proposals, and PR template with task ID, before/after, risks, tests and rollback. Check links, command examples and Mermaid on change. Archive superseded decisions by linking successors. Never rewrite historical results.

<a id="s45"></a>

## 45. Implementation roadmap

Consolidated around observable product gates. P0 blocks MVP, P1 blocks stable CLI, P2 adds value after stability, P3 requires new business or research authorization. Estimates include tests, documentation and review. Phase 00 covers remaining alignment after this assessment.

|Phase|Title|Priority|Days|Depends on|Target|
|---|---|---|---|---|---|
|00|[Alignment and baseline](#phase-00)|P0|2–3|None|review|
|01|[Foundation and policy](#phase-01)|P0|5–8|00|prototype scaffold|
|02|[Streaming local prototype](#phase-02)|P0|5–9|01|prototype|
|03|[Profiles and credentials](#phase-03)|P0|6–10|02|internal alpha|
|04|[Provider and CLI alpha](#phase-04)|P0|9–16|03|public alpha|
|05|[Durable CLI MVP](#phase-05)|P0|8–13|04|CLI MVP|
|06|[Defensive workflows and beta](#phase-06)|P1|6–11|05|beta|
|07|[CLI release engineering](#phase-07)|P1|8–14|06|CLI v1.0|
|08|[Desktop client and release](#phase-08)|P2|21–39|07|desktop v1.0|
|09|[Evaluation readiness](#phase-09)|P2|10–18|07|evaluation report|
|10|[Conditional specialization and integration](#phase-10)|P3|14–28|09|model preview|
|11|[Optional hosted pilot](#phase-11)|P3|20–39|10|private service pilot|

<a id="s46"></a>

## 46. Detailed phase specifications

Each task defines one proposed PR. The task ID joins its description and estimate to the path, test and branch tables. `G` = `src/gemma_cyber`, `H` = `G/harness`, `T` = `tests/harness`. Create means absent at the review pin and proposed at that step. Modify includes earlier phase outputs. Paths are principal touchpoints. Every implementation PR includes corresponding tests and documentation. “None” still requires owner scope approval. Each validation command is a targeted check alongside [section 42](#s42) and the listed manual evidence. Future commands assume updated dev extras including harness tests, with desktop tests installed only for that lane. No command authorizes training, spending or release.

<a id="phase-00"></a>

### Phase 00 — Alignment and baseline

**Status** Planned · **Priority** P0 · **Complexity** Low · **Estimated effort** 2–3 developer-days · **Dependencies** None · **Target release** review

**Objective and rationale.** Reconcile the three roadmaps and define compatibility before adding entry points.

**Scope.** Documentation and decisions only. No product edits. **Existing implementation.** `PROJECT_PLAN.md`, agent plan, #8 and #9. **Technical dependencies.** Git, gh and reviewed Python environment.

#### Proposed changes and tasks

- [ ] **P00-T01 — Freeze contracts** (P0, Low, 1-2 d). Record current console exits, test subset, pins, branches and PR overlaps.
- [ ] **P00-T02 — Ratify direction** (P0, Low, 1 d). Map old plans to new decisions and obtain scope and temporary command approval.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`docs/baseline.md`|Create|Freeze contracts|
|`docs/plan-index.md`|Create|Ratify direction|

#### Acceptance criteria and testing requirements

Owner ratifies scope, deferrals and a development command.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P00-T01|Reproducible evidence for all three scripts and no-tools rule|Repeat selected pytest with reviewed src|
|P00-T02|Owner records approved decisions and exclusions|Validate links and compare against live heads|

**Validation command** (available now, plus [section 10](#s10) baseline)

```sh
git status --short --branch && git log -1 origin/main
```

**Security and privacy.** No sensitive local paths or personal session data in evidence.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Conflicting plans|High|High|Record precedence and pending PR owners in one index|

**Rollback strategy.** Withdraw proposed precedence and retain original plans.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P00-T01|`docs/phase-00-baseline`|Freeze contracts|None|
|P00-T02|`docs/phase-00-scope`|Ratify direction|P00-T01|

#### Definition of done

- [ ] Owner ratifies scope, deferrals and a development command.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables an approved scope for a parallel CLI.

<a id="phase-01"></a>

### Phase 01 — Foundation and policy

**Status** Planned · **Priority** P0 · **Complexity** Medium · **Estimated effort** 5–8 developer-days · **Dependencies** 00 · **Target release** prototype scaffold

**Objective and rationale.** Separate a tool-free installation and enforce a default deny decision before networking exists.

**Scope.** Composition, events and policy. No provider access. **Existing implementation.** pyproject extras, agent types and import tests. **Technical dependencies.** uv, Typer, Pydantic, pytest.

#### Proposed changes and tasks

- [ ] **P01-T01 — Isolate installation** (P0, Medium, 1-2 d). Add opt-in harness extra and help/version entry with no network or workspace scan.
- [ ] **P01-T02 — Type the event stream** (P0, Medium, 2-3 d). Extract immutable request, event, cancellation and safe error types with fake examples.
- [ ] **P01-T03 — Deny unapproved actions** (P0, High, 2-3 d). Implement pure scope and destination decisions and allowlisted diagnostics.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`pyproject.toml`|Modify|Isolate installation|
|`uv.lock`|Modify|Isolate installation|
|`H/cli.py`|Create|Isolate installation|
|`H/contracts.py`|Create|Type the event stream|
|`T/test_events.py`|Create|Type the event stream|
|`H/policy.py`|Create|Deny unapproved actions|
|`T/test_policy.py`|Create|Deny unapproved actions|

#### Acceptance criteria and testing requirements

Help works in a clean harness install with all capabilities denied.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P01-T01|Base and three prior scripts retain behavior|Install base, agent and harness wheels separately|
|P01-T02|Exhaustive terminal states and no UI imports|Replay ordered and invalid sequences|
|P01-T03|All new capabilities start denied|Assert zero sends and no secret sinks for denied matrix|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/harness/test_policy.py tests/agent/test_import_boundary.py
```

**Security and privacy.** No shell, files or provider imports during help. Block deny-path side effects.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Import side effects|High|Medium|Clean base and harness-only installs plus module graph assertions|

**Rollback strategy.** Remove new extra and script in a reviewed revert. Leave old scripts intact.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P01-T01|`feat/phase-01-package`|Isolate installation|P00-T02|
|P01-T02|`feat/phase-01-contracts`|Type the event stream|P00-T02|
|P01-T03|`feat/phase-01-policy`|Deny unapproved actions|P01-T01, P01-T02|

#### Definition of done

- [ ] Help works in a clean harness install with all capabilities denied.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables a fixture-driven turn.

<a id="phase-02"></a>

### Phase 02 — Streaming local prototype

**Status** Planned · **Priority** P0 · **Complexity** High · **Estimated effort** 5–9 developer-days · **Dependencies** 01 · **Target release** prototype

**Objective and rationale.** Deliver a useful local prompt while proving cancellation and truthful completion.

**Scope.** Single-turn CLI and memory REPL. No cloud or persistence. **Existing implementation.** FakeProvider, ollama_chat.py, runtime worker bridge. **Technical dependencies.** asyncio, HTTPX, Rich, local Ollama for acceptance.

#### Proposed changes and tasks

- [ ] **P02-T01 — Run synthetic turns** (P0, High, 2-3 d). Drive bounded asynchronous events, budgets, cancellation and producer cleanup.
- [ ] **P02-T02 — Connect local Ollama** (P0, High, 2-4 d). Adapt chat and tags to async, explicit local consent and offline checks.
- [ ] **P02-T03 — Expose local prompt loop** (P0, Medium, 1-2 d). Wire ask, stdin and chat with visible model, cancel and plain rendering.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`H/turns.py`|Create|Run synthetic turns|
|`H/providers/fake.py`|Create|Run synthetic turns|
|`H/providers/ollama.py`|Create|Connect local Ollama|
|`T/test_ollama.py`|Create|Connect local Ollama|
|`H/cli.py`|Modify|Expose local prompt loop|
|`T/test_prompt.py`|Create|Expose local prompt loop|

#### Acceptance criteria and testing requirements

With cloud disabled, launch a two-turn conversation, interrupt and exit cleanly.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P02-T01|Exactly one terminal event and no pending producer|Stall, cancel, backpressure and partial completion|
|P02-T02|Missing tag gives recovery hint and EOF never succeeds alone|NDJSON fixtures plus disconnected local model smoke|
|P02-T03|Two-turn local chat and one-shot pipe work on a clean install|Fake terminal, pipe and real offline run|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/harness/test_ollama.py tests/harness/test_prompt.py
```

**Security and privacy.** Use synthetic text and verified offline weights. No remote fallback.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Stream hangs|High|Medium|Bound idle time and close active transport on cancellation|

**Rollback strategy.** Disable new adapter and keep fixture mode available. Preserve local weights.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P02-T01|`feat/phase-02-turn`|Run synthetic turns|P01-T03|
|P02-T02|`feat/phase-02-ollama`|Connect local Ollama|P02-T01|
|P02-T03|`feat/phase-02-prompt`|Expose local prompt loop|P02-T02|

#### Definition of done

- [ ] With cloud disabled, launch a two-turn conversation, interrupt and exit cleanly.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables functional local CLI.

<a id="phase-03"></a>

### Phase 03 — Profiles and credentials

**Status** Planned · **Priority** P0 · **Complexity** High · **Estimated effort** 6–10 developer-days · **Dependencies** 02 · **Target release** internal alpha

**Objective and rationale.** Bind endpoint, account and billing mode before allowing remote data.

**Scope.** User settings, vault and consent. No subscription login. **Existing implementation.** agent/config.py and sanitize.py. **Technical dependencies.** platformdirs, keyring and native backends.

#### Proposed changes and tasks

- [ ] **P03-T01 — Validate profiles** (P0, Medium, 2-3 d). Define platform paths, strict TOML, source reporting and project allowlist.
- [ ] **P03-T02 — Bind accounts** (P0, High, 2-4 d). Implement masked login, replacement, logout, headless opt-in and backend allowlist.
- [ ] **P03-T03 — Preview egress** (P0, High, 2-3 d). Bind immutable payload to account, model, origin, cost and expiry.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`H/config.py`|Create|Validate profiles|
|`T/test_config.py`|Create|Validate profiles|
|`H/auth.py`|Create|Bind accounts|
|`T/test_auth.py`|Create|Bind accounts|
|`H/policy.py`|Modify|Preview egress|
|`H/turns.py`|Modify|Preview egress|
|`T/test_egress.py`|Create|Preview egress|

#### Acceptance criteria and testing requirements

No request can carry a credential outside its approved account and destination.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P03-T01|Project cannot override recipient or trust|Layer conflicts, spaces and invalid schema|
|P03-T02|Locked vault fails safely and logout affects one account|Two profiles, simulated vault errors and native smoke|
|P03-T03|Changed content or destination invalidates grant|Mock outbound capture and cancellation race|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/harness/test_auth.py tests/harness/test_egress.py
```

**Security and privacy.** No secret values in fixtures, errors, prompts, telemetry or config.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Silent key misrouting|High|Medium|Record canonical origin in account and grant and recheck on send|

**Rollback strategy.** Disable remote profiles. Preserve config backup and offer vault cleanup before downgrade.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P03-T01|`feat/phase-03-settings`|Validate profiles|P02-T03|
|P03-T02|`feat/phase-03-vault`|Bind accounts|P03-T01|
|P03-T03|`feat/phase-03-consent`|Preview egress|P03-T02|

#### Definition of done

- [ ] No request can carry a credential outside its approved account and destination.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables safe multi-provider integration.

<a id="phase-04"></a>

### Phase 04 — Provider and CLI alpha

**Status** Planned · **Priority** P0 · **Complexity** High · **Estimated effort** 9–16 developer-days · **Dependencies** 03 · **Target release** public alpha

**Objective and rationale.** Prove different wire protocols behind the same command and event contract.

**Scope.** BYOK, compatible endpoint, switching and usage. No plugins. **Existing implementation.** openai_compat.py, ui/render.py and agent CLI handlers. **Technical dependencies.** HTTPX MockTransport, prompt_toolkit, provider docs.

#### Proposed changes and tasks

- [ ] **P04-T01 — Add OpenAI Responses** (P0, High, 2-4 d). Map content, terminal states and typed errors with explicit storage settings.
- [ ] **P04-T02 — Add Anthropic Messages** (P0, High, 2-4 d). Map separate system field, content blocks, usage and lifecycle.
- [ ] **P04-T03 — Constrain compatible chat** (P0, High, 2-3 d). Require explicit endpoint and tested termination profile, no implicit feature support.
- [ ] **P04-T04 — Ship CLI preview** (P0, High, 3-5 d). Wire registry, onboarding, model switch, doctor, usage, JSONL and clean wheel guide.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`H/providers/responses.py`|Create|Add OpenAI Responses|
|`T/test_responses.py`|Create|Add OpenAI Responses|
|`H/providers/messages.py`|Create|Add Anthropic Messages|
|`T/test_messages.py`|Create|Add Anthropic Messages|
|`H/providers/compatible.py`|Create|Constrain compatible chat|
|`T/test_compatible.py`|Create|Constrain compatible chat|
|`H/providers/registry.py`|Create|Ship CLI preview|
|`H/cli.py`|Modify|Ship CLI preview|
|`docs/harness.md`|Create|Ship CLI preview|

#### Acceptance criteria and testing requirements

A fresh user can select all four adapter types and recover from simulated provider failure.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P04-T01|Incomplete and refused responses classified correctly|Replay SSE, refusal, timeout and rate limits|
|P04-T02|Same turn suite passes without vendor fields in views|Replay block boundaries and stream error|
|P04-T03|Truncated or malformed stream cannot become success|SSE split, missing marker and custom host credential separation|
|P04-T04|Four profiles run common fixtures, untested routes labeled preview|PTY, pipe, wheel install and synthetic cross-provider trip|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/harness -k "responses or messages or compatible"
```

**Security and privacy.** No paid call without explicit approval. No credential forwarding between profiles.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Unexpected charges|High|Medium|Explicit pricing source and no replay after acceptance|

**Rollback strategy.** Disable failing profile, retain local chat and user settings, never auto-reroute.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P04-T01|`feat/phase-04-responses`|Add OpenAI Responses|P03-T03|
|P04-T02|`feat/phase-04-messages`|Add Anthropic Messages|P03-T03|
|P04-T03|`feat/phase-04-compat`|Constrain compatible chat|P03-T03|
|P04-T04|`feat/phase-04-alpha`|Ship CLI preview|P04-T01, P04-T02, P04-T03|

#### Definition of done

- [ ] A fresh user can select all four adapter types and recover from simulated provider failure.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables an installable cross-provider preview.

<a id="phase-05"></a>

### Phase 05 — Durable CLI MVP

**Status** Planned · **Priority** P0 · **Complexity** High · **Estimated effort** 8–13 developer-days · **Dependencies** 04 · **Target release** CLI MVP

**Objective and rationale.** Make saved conversations reliable across restarts and model changes.

**Scope.** SQLite, context limits, import and deletion. No sync or automatic summary. **Existing implementation.** agent/sessions.py, context.py and session tests. **Technical dependencies.** sqlite3, JSON, temporary databases.

#### Proposed changes and tasks

- [ ] **P05-T01 — Commit durable turns** (P0, High, 3-5 d). Implement schema, transactional finalization, expiry and backup recovery.
- [ ] **P05-T02 — Budget model switches** (P0, High, 2-3 d). Pack complete turns with source labels, context preview and explicit transfer.
- [ ] **P05-T03 — Deliver session controls** (P0, High, 3-5 d). Add list, save, resume, preview import, redacted export, delete and purge.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`H/sessions.py`|Create|Commit durable turns|
|`T/test_store.py`|Create|Commit durable turns|
|`H/context.py`|Create|Budget model switches|
|`H/turns.py`|Modify|Budget model switches|
|`H/cli.py`|Modify|Deliver session controls|
|`H/sessions.py`|Modify|Deliver session controls|
|`T/test_journey.py`|Create|Deliver session controls|

#### Acceptance criteria and testing requirements

All fourteen journeys in [section 50](#s50) pass with restart and removal evidence.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P05-T01|Restart preserves completed turns, pending never replays|Interrupt commit, stale writer, disk full and restore|
|P05-T02|Smaller model cannot receive excess or silent cross-account history|Boundary lengths and changed provider tests|
|P05-T03|Full MVP sequence passes after fresh install and restart|Round-trip legacy copy, corrupt export and expiry|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/harness/test_store.py tests/harness/test_journey.py
```

**Security and privacy.** Private ACLs, opt-in history, no resurrection of grants.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|History corruption|High|Medium|Backup, revision checks and crash injection|

**Rollback strategy.** Freeze writes, preserve the new DB, restore a verified compatible copy, keep JSONL originals.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P05-T01|`feat/phase-05-store`|Commit durable turns|P04-T04|
|P05-T02|`feat/phase-05-context`|Budget model switches|P05-T01|
|P05-T03|`feat/phase-05-portability`|Deliver session controls|P05-T02|

#### Definition of done

- [ ] All fourteen journeys in [section 50](#s50) pass with restart and removal evidence.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables repeatable user journeys.

<a id="phase-06"></a>

### Phase 06 — Defensive workflows and beta

**Status** Planned · **Priority** P1 · **Complexity** High · **Estimated effort** 6–11 developer-days · **Dependencies** 05 · **Target release** beta

**Objective and rationale.** Differentiate through evidence-backed drafts and accessible terminal behavior.

**Scope.** Approved text attachments, report templates and terminal polish. No execution or full TUI. **Existing implementation.** workspace.py, permissions.py and ui/repl.py. **Technical dependencies.** pathlib, Rich, PTY and native console tests.

#### Proposed changes and tasks

- [ ] **P06-T01 — Approve selected files** (P1, High, 2-4 d). Constrain opened text snapshots to approved root, size, identity and digest.
- [ ] **P06-T02 — Add guided drafts** (P1, Medium, 2-3 d). Build advisory, log summary, policy and maintenance templates with evidence and uncertainty.
- [ ] **P06-T03 — Polish terminal UX** (P1, Medium, 2-4 d). Complete shortcuts, accessible output, usage view, Markdown and safe diagnostics.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`H/evidence.py`|Create|Approve selected files|
|`T/test_evidence.py`|Create|Approve selected files|
|`H/workflows.py`|Create|Add guided drafts|
|`T/test_workflows.py`|Create|Add guided drafts|
|`H/terminal.py`|Create|Polish terminal UX|
|`H/cli.py`|Modify|Polish terminal UX|
|`T/test_terminal.py`|Create|Polish terminal UX|

#### Acceptance criteria and testing requirements

Complete a source-labeled advisory draft in plain and rich consoles without unapproved reads.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P06-T01|Only approved immutable bytes reach provider|Path aliases, changed files, refusal and size limits|
|P06-T02|Every factual draft references supplied sources or states unknown|Synthetic missing evidence, irrelevant instructions and benign education|
|P06-T03|Readable at narrow width and on non-color terminals|PTY snapshots, PowerShell, Fish, Ctrl+C and Unicode|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/harness/test_evidence.py tests/harness/test_terminal.py
```

**Security and privacy.** Preview exact snapshot. External instructions have zero authority.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Misleading or sensitive output|High|Medium|Require source labels and preview every attachment|

**Rollback strategy.** Turn off imports and templates, preserve saved text as inert history.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P06-T01|`feat/phase-06-evidence`|Approve selected files|P05-T03|
|P06-T02|`feat/phase-06-drafts`|Add guided drafts|P06-T01|
|P06-T03|`feat/phase-06-terminal`|Polish terminal UX|P05-T03|

#### Definition of done

- [ ] Complete a source-labeled advisory draft in plain and rich consoles without unapproved reads.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables a candidate for stable packaging.

<a id="phase-07"></a>

### Phase 07 — CLI release engineering

**Status** Planned · **Priority** P1 · **Complexity** High · **Estimated effort** 8–14 developer-days · **Dependencies** 06 · **Target release** CLI v1.0

**Objective and rationale.** Validate installation, upgrades and recovery on real machines before promising stability.

**Scope.** Release automation and support policy. No desktop distribution. **Existing implementation.** CI package job, Docker and smoke tests. **Technical dependencies.** GitHub Actions, uv build, signing and package ownership.

#### Proposed changes and tasks

- [ ] **P07-T01 — Expand CI economically** (P1, Medium, 2-4 d). Add compatibility, docs and native smoke jobs while preserving required checks.
- [ ] **P07-T02 — Rehearse release** (P1, High, 3-5 d). Build signed candidate, SBOM, provenance, migration and rollback instructions.
- [ ] **P07-T03 — Qualify CLI v1** (P1, High, 3-5 d). Collect independent provider and OS evidence, publish supported scope and security policy.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`.github/workflows/ci.yml`|Modify|Expand CI economically|
|`T/test_install.py`|Create|Expand CI economically|
|`.github/workflows/release.yml`|Create|Rehearse release|
|`docs/upgrades.md`|Create|Rehearse release|
|`SECURITY.md`|Create|Qualify CLI v1|
|`CONTRIBUTING.md`|Create|Qualify CLI v1|
|`README.md`|Modify|Qualify CLI v1|

#### Acceptance criteria and testing requirements

Signed install, upgrade, downgrade recovery and supported provider journeys pass on the published matrix.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P07-T01|Clean installs exercise advertised matrix|Inspect job conclusions and artifact inventory|
|P07-T02|Verified artifact reversibly upgrades prior supported schema|Reject altered artifact and drill interrupted upgrade|
|P07-T03|Every stable claim has dated evidence and approval|Live approved routes, offline Ollama, package, restore and uninstall|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv build && uv run --no-sync pytest tests/harness/test_install.py
```

**Security and privacy.** Protect signing identities and publish only after owner approval.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Unusable upgrade|High|Medium|Clean install and interrupted upgrade rehearsal on each advertised OS|

**Rollback strategy.** Withdraw bad artifact, publish advisory and restore prior signed build with compatible backup.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P07-T01|`release/phase-07-matrix`|Expand CI economically|P06-T02, P06-T03|
|P07-T02|`release/phase-07-upgrade`|Rehearse release|P07-T01|
|P07-T03|`release/phase-07-stable`|Qualify CLI v1|P07-T02|

#### Definition of done

- [ ] Signed install, upgrade, downgrade recovery and supported provider journeys pass on the published matrix.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables a stable library for desktop and evaluation.

<a id="phase-08"></a>

### Phase 08 — Desktop client and release

**Status** Planned · **Priority** P2 · **Complexity** Very High · **Estimated effort** 21–39 developer-days · **Dependencies** 07 · **Target release** desktop v1.0

**Objective and rationale.** Reuse the proven core for people who prefer a graphical workflow.

**Scope.** Native shell through signed release. No service daemon or cloud sync. **Existing implementation.** CLI contracts, user profiles and session store from P01–07. **Technical dependencies.** PySide6, pytest-qt, native builders and signing identities.

#### Proposed changes and tasks

- [ ] **P08-T01 — Prove desktop integration** (P2, High, 4-7 d). Prototype Qt worker bridge, accessibility and per-host packaging with licensing inventory.
- [ ] **P08-T02 — Deliver desktop MVP** (P2, High, 8-14 d). Bind transcript, sessions, settings, credentials, permissions and usage to shared service.
- [ ] **P08-T03 — Complete native UX** (P2, High, 4-8 d). Add approved attachments, diagnostics, activity, themes and assistive technology fixes.
- [ ] **P08-T04 — Qualify desktop release** (P2, High, 5-10 d). Sign packages and verify clean installs, update and rollback on target OS.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`H/desktop/bridge.py`|Create|Prove desktop integration|
|`tests/desktop/test_bridge.py`|Create|Prove desktop integration|
|`H/desktop/window.py`|Create|Deliver desktop MVP|
|`tests/desktop/test_parity.py`|Create|Deliver desktop MVP|
|`H/desktop/views.py`|Create|Complete native UX|
|`docs/desktop.md`|Create|Complete native UX|
|`.github/workflows/desktop.yml`|Create|Qualify desktop release|
|`docs/desktop-release.md`|Create|Qualify desktop release|

#### Acceptance criteria and testing requirements

A CLI conversation survives a desktop edit and CLI reopen on each released OS.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P08-T01|No GUI-thread network call, every target launches sample|Cancel on close, event order and native package smoke|
|P08-T02|Resume CLI session, stream, cancel, export and delete across clients|Qt interaction, competing writer and identical policy decisions|
|P08-T03|All essential actions usable with keyboard and spoken labels|VoiceOver, NVDA, Orca and high DPI|
|P08-T04|Verified public artifacts per supported platform after authorization|Clean-host upgrade, invalid signature and uninstall|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/desktop
```

**Security and privacy.** Use native vault via core. Escape all content and deny orphaned approvals.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Platform parity and licensing|High|Medium|Spike each host before committing UI effort and review Qt obligations|

**Rollback strategy.** Uninstall desktop independently, keep CLI and matching schema available.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P08-T01|`feat/phase-08-shell`|Prove desktop integration|P07-T03|
|P08-T02|`feat/phase-08-chat`|Deliver desktop MVP|P08-T01|
|P08-T03|`feat/phase-08-access`|Complete native UX|P08-T02|
|P08-T04|`feat/phase-08-ship`|Qualify desktop release|P08-T03|

#### Definition of done

- [ ] A CLI conversation survives a desktop edit and CLI reopen on each released OS.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables shared-client maintenance.

<a id="phase-09"></a>

### Phase 09 — Evaluation readiness

**Status** Planned · **Priority** P2 · **Complexity** High · **Estimated effort** 10–18 developer-days · **Dependencies** 07 · **Target release** evaluation report

**Objective and rationale.** Measure residual errors before considering model spend.

**Scope.** Rights review, baseline and retrieval comparison. No training. **Existing implementation.** evaluation harness, v2–v4, ledgers and exp-002r. **Technical dependencies.** existing scorers, local inference, approved data and human review.

#### Proposed changes and tasks

- [ ] **P09-T01 — Freeze evaluation manifest** (P2, High, 3-5 d). Select permitted defensive cases and preregister outcome, splits and power.
- [ ] **P09-T02 — Measure baseline gap** (P2, High, 5-9 d). Compare current base, two small alternatives and lexical retrieval under matched budgets.
- [ ] **P09-T03 — Decide whether to specialize** (P2, Medium, 2-4 d). Publish blinded error taxonomy, gap, cost cap and go or stop record.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`DATA_LICENSES.md`|Modify|Freeze evaluation manifest|
|`experiments/defensive/manifest.md`|Create|Freeze evaluation manifest|
|`G/evaluation/comparison.py`|Create|Measure baseline gap|
|`tests/test_comparison.py`|Create|Measure baseline gap|
|`experiments/defensive/decision.md`|Create|Decide whether to specialize|

#### Acceptance criteria and testing requirements

Independent rerun yields the same promotion decision with signed rights manifest.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P09-T01|All cases trace to approved rights and disjoint groups|Schema, duplicate, privacy and contamination checks|
|P09-T02|Paired per-case metrics, costs and uncertainty reproducible|Offline fixtures then repeat on pinned local runtimes|
|P09-T03|Every training gate explicitly passed or blocked|Independent score recomputation and rights review|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/test_comparison.py tests/test_contamination.py
```

**Security and privacy.** No private conversations or uncertain redistribution rights.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Contamination or ambiguous rights|High|High|Freeze split and quarantine sources before scoring|

**Rollback strategy.** Withdraw contaminated report and rerun with a fresh held-out split, preserve history.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P09-T01|`feat/phase-09-rights`|Freeze evaluation manifest|P07-T03|
|P09-T02|`feat/phase-09-compare`|Measure baseline gap|P09-T01|
|P09-T03|`feat/phase-09-verdict`|Decide whether to specialize|P09-T02|

#### Definition of done

- [ ] Independent rerun yields the same promotion decision with signed rights manifest.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables a defensible stop or proceed decision.

<a id="phase-10"></a>

### Phase 10 — Conditional specialization and integration

**Status** Planned · **Priority** P3 · **Complexity** Very High · **Estimated effort** 14–28 developer-days · **Dependencies** 09 · **Target release** model preview

**Objective and rationale.** Test one justified specialization and ship only if safer and materially better.

**Scope.** One separately approved pilot and optional local artifact. No fleet hosting. **Existing implementation.** training helpers, MLX configs, registry and GGUF verification. **Technical dependencies.** isolated MLX or PEFT environment, approved compute and rights.

#### Proposed changes and tasks

- [ ] **P10-T01 — Test one specialization** (P3, High, 6-12 d). Only after approval, isolate one permitted method, budget and dataset revision.
- [ ] **P10-T02 — Evaluate once** (P3, High, 4-8 d). Compare candidate to strongest untuned reference using unchanged criteria.
- [ ] **P10-T03 — Qualify model profile** (P3, High, 4-8 d). If gates pass, validate artifact and register through existing protocol with notices.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`configs/training/pilot.yaml`|Create|Test one specialization|
|`experiments/pilot/manifest.md`|Create|Test one specialization|
|`experiments/pilot/results.md`|Create|Evaluate once|
|`docs/model-card.md`|Modify|Evaluate once|
|`data/models/registry.json`|Modify|Qualify model profile|
|`docs/model-release.md`|Create|Qualify model profile|

#### Acceptance criteria and testing requirements

Publish a negative result or a model card with reproducible superiority and a reversible integration.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P10-T01|Budget stop tested and all inputs recorded|Dry-run manifest, holdout isolation and reproducibility review|
|P10-T02|Report includes uncertainty, harms and explicit decision|Blind rescoring, regression, privacy and runtime measurement|
|P10-T03|Select and revert model without application changes|Local load, quantized parity, checksum and rollback|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/test_training_sft.py tests/test_verify_gguf.py tests/test_inference_registry.py
```

**Security and privacy.** Separate owner approval for compute and release. Keep weights out of Git.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Negative result or overspend|High|High|Pre-register stop criteria and cap one bounded experiment|

**Rollback strategy.** Retain baseline as default, disable candidate profile and preserve negative report.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P10-T01|`feat/phase-10-pilot`|Test one specialization|P09-T03|
|P10-T02|`feat/phase-10-score`|Evaluate once|P10-T01|
|P10-T03|`feat/phase-10-integrate`|Qualify model profile|P10-T02|

#### Definition of done

- [ ] Publish a negative result or a model card with reproducible superiority and a reversible integration.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables optional public model release.

<a id="phase-11"></a>

### Phase 11 — Optional hosted pilot

**Status** Planned · **Priority** P3 · **Complexity** Very High · **Estimated effort** 20–39 developer-days · **Dependencies** 10 · **Target release** private service pilot

**Objective and rationale.** Assess a managed inference product only with demand and sustainable operating budget.

**Scope.** Limited tenant pilot after separate authorization. No general availability. **Existing implementation.** api/app.py, api/auth.py, deployment references and restore drill. **Technical dependencies.** FastAPI, managed identity, PostgreSQL if multi-user, approved infrastructure.

#### Proposed changes and tasks

- [ ] **P11-T01 — Check service viability** (P3, Medium, 4-7 d). Validate demand, service constraints, rights and cost ceiling before provisioning.
- [ ] **P11-T02 — Isolate hosted usage** (P3, High, 10-20 d). After separate authorization, design and validate identity, quotas, metering and deletion.
- [ ] **P11-T03 — Rehearse limited service** (P3, High, 6-12 d). Gate private pilot on restore, alerts, billing, opt-out and shutdown drills.

#### Files and directories

|Path|Action|Purpose|
|---|---|---|
|`docs/service-decision.md`|Create|Check service viability|
|`G/api/pilot.py`|Create|Isolate hosted usage|
|`tests/test_pilot.py`|Create|Isolate hosted usage|
|`docs/pilot-operations.md`|Create|Rehearse limited service|
|`tests/test_pilot_recovery.py`|Create|Rehearse limited service|

#### Acceptance criteria and testing requirements

Pilot remains closed until tenant, cost, recovery and authorization gates all pass.

|Task|Observable acceptance|Required tests or evidence|
|---|---|---|
|P11-T01|Written operating owner, cost ceiling, consent and shutdown terms|Review demand evidence and cost sensitivity|
|P11-T02|No cross-account reads and no local-agent imports|Synthetic tenant separation, quota race, outage and log minimization|
|P11-T03|Documented restore target met and budget alarm stops admissions|Authorized staging restore, load, deletion and rollback|

**Validation command** (future, after dependencies and fixtures exist)

```sh
uv run --no-sync pytest tests/test_pilot.py tests/test_pilot_recovery.py
```

**Security and privacy.** Separate service authorization and retention policy, no desktop or agent access.

#### Risks and mitigations

|Risk|Impact|Likelihood|Mitigation|
|---|---|---|---|
|Tenant leakage or runaway cost|High|Medium|Independent isolation review, per-tenant budgets and global stop|

**Rollback strategy.** Close admissions, revoke pilot access, reconcile usage and return or delete data per agreement.

#### Suggested pull requests

|PR|Proposed branch|Scope|Dependencies|
|---|---|---|---|
|P11-T01|`feat/phase-11-economics`|Check service viability|P10-T03|
|P11-T02|`feat/phase-11-tenancy`|Isolate hosted usage|P11-T01|
|P11-T03|`feat/phase-11-operations`|Rehearse limited service|P11-T02|

#### Definition of done

- [ ] Pilot remains closed until tenant, cost, recovery and authorization gates all pass.
- [ ] Attach the task evidence above, document limitations and demonstrate the rollback or stop decision.

**Next phase.** Completion enables a separate go-live review.

<a id="s47"></a>

## 47. Master task backlog

Ordered index into [section 46](#s46), the single source for task detail. Each ID is defined once. Repetitions are references. PR dependencies are prerequisites for integration. Work on separate adapter fixtures can proceed independently after consent. P06 terminal and evidence work are independent. P08 and P09 can proceed independently after P07.

|ID|Task|Priority|Depends on|Days|Phase specification|
|---|---|---|---|---|---|
|P00-T01|Freeze contracts|P0|None|1-2|[Files, test and PR](#phase-00)|
|P00-T02|Ratify direction|P0|P00-T01|1|[Files, test and PR](#phase-00)|
|P01-T01|Isolate installation|P0|P00-T02|1-2|[Files, test and PR](#phase-01)|
|P01-T02|Type the event stream|P0|P00-T02|2-3|[Files, test and PR](#phase-01)|
|P01-T03|Deny unapproved actions|P0|P01-T01, P01-T02|2-3|[Files, test and PR](#phase-01)|
|P02-T01|Run synthetic turns|P0|P01-T03|2-3|[Files, test and PR](#phase-02)|
|P02-T02|Connect local Ollama|P0|P02-T01|2-4|[Files, test and PR](#phase-02)|
|P02-T03|Expose local prompt loop|P0|P02-T02|1-2|[Files, test and PR](#phase-02)|
|P03-T01|Validate profiles|P0|P02-T03|2-3|[Files, test and PR](#phase-03)|
|P03-T02|Bind accounts|P0|P03-T01|2-4|[Files, test and PR](#phase-03)|
|P03-T03|Preview egress|P0|P03-T02|2-3|[Files, test and PR](#phase-03)|
|P04-T01|Add OpenAI Responses|P0|P03-T03|2-4|[Files, test and PR](#phase-04)|
|P04-T02|Add Anthropic Messages|P0|P03-T03|2-4|[Files, test and PR](#phase-04)|
|P04-T03|Constrain compatible chat|P0|P03-T03|2-3|[Files, test and PR](#phase-04)|
|P04-T04|Ship CLI preview|P0|P04-T01, P04-T02, P04-T03|3-5|[Files, test and PR](#phase-04)|
|P05-T01|Commit durable turns|P0|P04-T04|3-5|[Files, test and PR](#phase-05)|
|P05-T02|Budget model switches|P0|P05-T01|2-3|[Files, test and PR](#phase-05)|
|P05-T03|Deliver session controls|P0|P05-T02|3-5|[Files, test and PR](#phase-05)|
|P06-T01|Approve selected files|P1|P05-T03|2-4|[Files, test and PR](#phase-06)|
|P06-T02|Add guided drafts|P1|P06-T01|2-3|[Files, test and PR](#phase-06)|
|P06-T03|Polish terminal UX|P1|P05-T03|2-4|[Files, test and PR](#phase-06)|
|P07-T01|Expand CI economically|P1|P06-T02, P06-T03|2-4|[Files, test and PR](#phase-07)|
|P07-T02|Rehearse release|P1|P07-T01|3-5|[Files, test and PR](#phase-07)|
|P07-T03|Qualify CLI v1|P1|P07-T02|3-5|[Files, test and PR](#phase-07)|
|P08-T01|Prove desktop integration|P2|P07-T03|4-7|[Files, test and PR](#phase-08)|
|P08-T02|Deliver desktop MVP|P2|P08-T01|8-14|[Files, test and PR](#phase-08)|
|P08-T03|Complete native UX|P2|P08-T02|4-8|[Files, test and PR](#phase-08)|
|P08-T04|Qualify desktop release|P2|P08-T03|5-10|[Files, test and PR](#phase-08)|
|P09-T01|Freeze evaluation manifest|P2|P07-T03|3-5|[Files, test and PR](#phase-09)|
|P09-T02|Measure baseline gap|P2|P09-T01|5-9|[Files, test and PR](#phase-09)|
|P09-T03|Decide whether to specialize|P2|P09-T02|2-4|[Files, test and PR](#phase-09)|
|P10-T01|Test one specialization|P3|P09-T03|6-12|[Files, test and PR](#phase-10)|
|P10-T02|Evaluate once|P3|P10-T01|4-8|[Files, test and PR](#phase-10)|
|P10-T03|Qualify model profile|P3|P10-T02|4-8|[Files, test and PR](#phase-10)|
|P11-T01|Check service viability|P3|P10-T03|4-7|[Files, test and PR](#phase-11)|
|P11-T02|Isolate hosted usage|P3|P11-T01|10-20|[Files, test and PR](#phase-11)|
|P11-T03|Rehearse limited service|P3|P11-T02|6-12|[Files, test and PR](#phase-11)|

<a id="s48"></a>

## 48. Pull request strategy

Branch from freshly verified main. Use short descriptive commits, for example `feat(core): bound stream cancellation`, `test(cli): preserve pipe output` and `docs: describe storage choices`. Conventional prefixes help changelog grouping without mandating release automation. One reviewable outcome per PR, split large desktop or service tasks into transport, UI and acceptance slices under the same ID. Include dependency links, support impact, absent evidence and rollback. No self-merge. Do not change branch protections. Use annotated version tags, release candidate before stable, changelog grouped by user-facing change and explicit data migration notes.

<a id="s49"></a>

## 49. Dependency graph

```mermaid
flowchart LR
 P00 --> P01 --> P02 --> P03 --> P04 --> P05 --> P06 --> P07
 P07 --> P08
 P07 --> P09
 P09 -->|approved gap| P10
 P10 -->|released model and demand| P11
```

CLI critical path is 00–07, with approval and real-provider qualification external gates. Desktop is the default next product. P09 can move earlier after v1 if independent evaluation matters more. P10 and P11 require positive decisions in addition to dependency completion. A negative model result closes the research question without unlocking hosting.

<a id="s50"></a>

## 50. MVP definition

Run the following journey on a clean supported machine. A scripted mock run establishes contract behavior. Require at least one authorized hosted BYOK route and one actual disconnected local route for the MVP claim. Other adapters remain preview until independently qualified.

|Step|Earliest proof|Stable MVP observation|
|---|---|---|
|1 Install|01|Clean wheel and harness extra, no source checkout|
|2 Launch|01|Help and setup without network|
|3 Configure|03|Profile persists with verified origin|
|4 Authenticate|03–04|Masked BYOK succeeds, locked vault errors safely|
|5 Select|02|Model and context shown|
|6 Converse|02|Second turn retains intended context|
|7 Stream|02|Visible delta, cancel and no false completion|
|8 Save|05|Explicit retention survives exit|
|9 Resume|05|Same complete turns after restart|
|10 Switch|04–05|Smaller window repacks, new recipient requires consent|
|11 Local|02|No external traffic with local weights|
|12 Recover|02–05|Missing server, quota or interrupted save has distinct remediation|
|13 Understand recipient|02–04|Before first send see exact destination, data and charge mode|
|14 Remove|03–05|Logout and delete, restart finds neither record|

<a id="s51"></a>

## 51. Release milestones

Versions are proposed product milestones, not existing package tags. Reconcile with current 0.1.0 metadata before tagging.

|Milestone|Exit|Intentionally excluded|
|---|---|---|
|Prototype P02-T01|Synthetic cancellable turn|Real transport and durable state|
|Functional local P02|Local ask and chat|Cloud credentials|
|Internal alpha P03|Trusted profiles and vault mocks plus native checks|Public cloud claims|
|Public alpha P04|Installable preview, four contract suites|Durable history guarantee|
|CLI MVP P05|[section 50](#s50) complete|Attachments, broad support|
|Beta P06|Consented drafts and terminal parity|Unrestricted tools, full-screen TUI|
|CLI v1.0 P07|Published support evidence, recovery and signed distribution|Subscription promises and desktop dependency|
|Desktop MVP P08-T02|Parity on essential workflows|General distribution|
|Desktop v1.0 P08|Signed tested target artifacts|Sync, team features and auto-downloads|
|First model P10|Rights, measurable win, card and rollback|Service SLA or launch date|

<a id="s52"></a>

## 52. Resource estimates

One developer-day means six focused hours including learning, implementation, fixtures, docs and review. Reserve an additional 25% of those hours for interruptions, maintenance, debugging, refactoring and integration surprises. Weeks are ceiling of cumulative days × 7.5 / weekly hours. No parallel speedup assumed. External account, reviewer and signing waits can add calendar time. Reforecast after P02 and each real provider. The 5-hour scenario makes platform breadth especially costly.

|Outcome|Cumulative days|5 h/week|10 h/week|20 h/week|
|---|---|---|---|---|
|Prototype, synthetic turn (P02-T01)|9–14|14–21|7–11|4–6|
|Functional CLI, offline (P02)|12–20|18–30|9–15|5–8|
|Public alpha (P04)|27–46|41–69|21–35|11–18|
|CLI MVP (P05)|35–59|53–89|27–45|14–23|
|Stable CLI (P07)|49–84|74–126|37–63|19–32|
|Desktop MVP (P08-T02)|61–105|92–158|46–79|23–40|
|Stable desktop (P08)|70–123|105–185|53–93|27–47|
|Evaluation readiness and first report (P09 after desktop)|80–141|120–212|60–106|30–53|
|Evaluation instead immediately after CLI v1|59–102|89–153|45–77|23–39|

The accelerated scenario assumes sustained availability. After a public release track support hours separately. If maintenance exceeds the reserve, delay new platforms first. The conditional 14–28 day model pilot excludes waiting for compute and repeated research cycles. The 20–39 day service estimate buys a limited pilot only.

<a id="s53"></a>

## 53. Cost estimates

USD planning scenarios at research date, before taxes and incident response. [Runpod listing](https://www.runpod.io/pricing) showed A100 PCIe 80 GB at $2.09/hour. [Network storage](https://docs.runpod.io/accounts-billing/billing) below 1 TB was $0.07/GB-month. These are arithmetic illustrations, not reservations, capacity guarantees or endorsements. Verify region, availability, data terms, transfer and current prices before any authorization.

|Cost class|Assumption|Exposure|
|---|---|---|
|One-time hardware|Reuse owned hardware for development and short-context local trials|$0 incremental purchase. If insufficient reduce model size or stop|
|Local inference|3–8B dense parameters at four bits roughly 1.5–4 GB raw weights plus quantization metadata, KV cache, runtime and OS. Try 16–32 GB total memory and 20–80 GB free disk as planning envelopes|Existing hardware. Electricity = extra kW × hours × local rate, e.g. 0.1–0.4 kW × 20 h × assumed $0.20 = $0.40–1.60|
|Default tests and evaluation|Synthetic CI and existing local models|$0 model API. Optional 2–10 rented GPU hours $4.18–20.90|
|Small experiments|1–4 hours at example rate|$2.09–8.36 per run|
|Conditional fine-tuning|8–40 GPU hours for one bounded pilot if it fits, excludes reruns|$16.72–83.60 plus evaluation. Benchmark throughput before approval|
|Recurring storage|50–200 GB for snapshots|$3.50–14/month plus backups|
|Hosted inference|40–730 GPU hours/month|$83.60–1,525.70/month before redundancy, CPU, idle disks and egress|
|Distribution and monitoring|Local logs and existing project releases first. Hosted allowance assumption $0–50/month excluding bandwidth, signing, store fees and tracing upgrades|Check artifact terms. Egress GB = artifact GB × downloads. Quote before distribution|
|Operations|Estimate 2–6 maintainer hours/month for CLI maintenance initially, 4–10 hours/week for service support|Opportunity cost at personal hourly value. No solo 24/7 commitment|

No infrastructure purchase, provisioning or API use is requested by this plan. For remote evaluation model spend use actual input, cached and output rates ([section 27](#s27)), preauthorize a dollar ceiling and stop on missing price evidence.

<a id="s54"></a>

## 54. Risk register

|Risk|Likelihood / impact|Trigger and response|Owner|
|---|---|---|---|
|CLI scope expands before utility|High / high|No working local loop by P02 upper estimate. Cut UI features and review block|Maintainer|
|Provider entitlement changes|High / high|Terms change or 403. Disable connector and requalify|Adapter owner|
|Recipient confusion|Medium / critical|One unapproved send blocks release, revoke relevant access and investigate|Core maintainer|
|Stale or lost sessions|Medium / high|Interrupted migration or conflicting writer. Freeze writes and restore copy|Storage owner|
|Native packaging gaps|High / medium|Unsigned or inaccessible platform. Mark unsupported until verified|Release owner|
|Evaluation leakage or unclear rights|Medium / high|Overlapping artifacts or missing license. Quarantine and invalidate comparisons|Research owner|
|Maintenance exceeds capacity|High / high|Support consumes reserve for two cycles. Freeze expansion and narrow support matrix|Maintainer|

Roles may be held by one person. Independent approval and independent evaluation still require another reviewer when specified.

<a id="s55"></a>

## 55. Success metrics

Track voluntarily reported, sanitized acceptance evidence. No background analytics. At each release record clean-install success by target, completed MVP steps out of 14, exact terminal-state errors, cancellation lag, known versus unknown cost records and restore results. Require all applicable steps, zero unauthorized sends, zero synthetic credential leaks, zero duplicate terminal events and successful restore for every promoted target. Time first local response separately from model loading. Ask three volunteer maintainers to complete setup and resume unaided. Investigate every point of confusion before widening distribution. Report small sample sizes and measure held-out draft acceptance separately from product usability.

<a id="s56"></a>

## 56. Deferred functionality

Full TUI only after observed navigation friction. Summaries, branching beyond consent forks and memory after reliable export and deletion. Third-party code extensions require a separate trust model, provenance and revocation. Reconsider subscription authentication after BYOK is stable and eligibility verified. No automatic context indexing, unrestricted execution, early training, model resale or always-on service.

<a id="s57"></a>

## 57. Open architectural questions

|Decision owner|Recommended default|Resolve by|
|---|---|---|
|Project owner|Approve neutral development command first, clear Wardquill separately|P00 and before public tags|
|Maintainer|Keep legacy scripts and explicit import indefinitely until adoption evidence|P07 deprecation review|
|Owner and testers|Qualify at least one hosted API with explicit capped access, otherwise remain preview|P05|
|Release owner|Limit supported platforms to tested native credentials and signed artifacts|P07 and P08|
|Research owner|Keep baselines if benefits are statistically unclear or rights ambiguous|P09|
|Product owner|No service before demonstrated demand, staffing and approved economics|P11|

<a id="s58"></a>

## 58. First 10 actionable implementation tasks

|Order|ID and action|Why now|
|---|---|---|
|1|[P00-T01](#phase-00) Freeze contracts|Protect the current scripts and evaluation evidence|
|2|[P00-T02](#phase-00) Ratify direction|Resolve competing backlogs before implementation|
|3|[P01-T01](#phase-01) Isolate installation|Prevent unwanted dependency activation|
|4|[P01-T02](#phase-01) Type the event stream|Give CLI and future UI one protocol|
|5|[P01-T03](#phase-01) Deny unapproved actions|Fail closed before any network client exists|
|6|[P02-T01](#phase-02) Run synthetic turns|Prove cancellation without spending money|
|7|[P02-T02](#phase-02) Connect local Ollama|Exercise the first real local wire format|
|8|[P02-T03](#phase-02) Expose local prompt loop|Let a user validate the product immediately|
|9|[P03-T01](#phase-03) Validate profiles|Prevent project data from changing recipients|
|10|[P03-T02](#phase-03) Bind accounts|Prepare safe BYOK before hosted calls|

Do not start remote adapters until P03-T03 also passes.

<a id="s59"></a>

## 59. Instructions for future implementation agents

1. Read this plan, any applicable AGENTS.md and repository guidance. Confirm owner authorization for the exact task and its prerequisites. This plan does not authorize code, model runs, purchases, signing or deployment.
2. Verify origin URL, fetch current main, inspect branch status, ancestry, open worktrees, branches, PRs and overlapping changes. Check actual source and prior evidence for an existing implementation. Report existing functionality accurately. Resolve dependency conflicts before editing.
3. Establish baseline tests and preserve unrelated changes. Create a dedicated branch from the approved base. Use an isolated worktree if needed. Never overwrite user work, force-push or implement directly on main.
4. Implement only the authorized task, include behavioral regression tests and relevant documentation. Avoid unrelated refactors, new dependencies without justification, premature model work and unapproved scope expansion.
5. Run common, task-specific and applicable release checks. Record exact commands, environment, counts, failures and skips. Do not claim a pass without execution or mark unmet gates complete. Keep mock, native, live provider and production evidence distinct.
6. Inspect the complete diff and staged paths, commit descriptively, push the dedicated branch and create a focused PR under the implementation authorization. Include task IDs, dependencies, rollback, evidence and unresolved issues. Return SHA, PR link and worktree status. Leave open for owner review. Never merge your own PR or bypass required checks.

**Current exception.** Only new planning documentation may be published in this assignment. Main requires review and status checks, so use `docs/project-redesign-and-implementation-plan` targeting main. No current authorization extends to implementation.

<a id="s60"></a>

## 60. References and research sources

Primary sources are linked with the decisions they support. Start with [repository snapshot](https://github.com/NovrusShehaj/Gemma4-CyberAi/tree/8b54c0a483b38e9822ef534c5922fd216b824582), [Decepticon snapshot](https://github.com/BitterSecurity/Decepticon/tree/89443061d9f16848b5337f47568c0e558cc81179), [industry matrix](#s15), [provider matrix](#s28), [subscription evidence](#s30), [model cards](#s38) and [cost inputs](#s53). GitHub source, README and license observations are static evidence. Product documentation describes advertised capabilities, subject to rollout, model and account restrictions. Proposed command flags and product features are design targets. Links to moving branches and pricing are time-sensitive. Recheck first-party docs, current terms and exact artifact hashes at each release. No provider behavior, trademark availability or operational readiness is certified by this research.
