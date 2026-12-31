# Progress and release log

## 31 December 2026 — Phase 0/1 draft
- Source: user-provided project specification, 796 lines, standalone public personal-repository request. No other project integrations, no paid model/cloud, no merge/publication approval.
- Primary source research completed for runner interfaces, independent verifier precedents (Harbor/TDFlow, SWE-bench Pro V2), test/mutation/static/dependency tooling, security and reproducible provenance.
- Architecture documents drafted; 20 design-register decisions and explicit acceptance limits included. Independent architecture review pending.
- Repo creation and code implementation **not yet performed** by this research pass. No test run, model invocation, benchmark score, deployed site, GitHub release or package. No existing repo/schedule modification.
- Next: independent review → isolated offline implementation → test/readback/PR (not automatic merge). Record actual exact commit/commands/results and known gaps in later append-only log entry. 

## Offline MVP implementation candidate — 31 December 2026

Implemented with Python 3.12.16, Pydantic 2.13.4, Typer 0.16.0, pytest 9.0.3 and fixed lock. Pure model-independent mock selection, exact manifest enrollment, real local Git baseline and detached worktree, independent four-case oracle, protected-path gate, narrow AST challenge, canonical structured report and digest chain, deterministic policy, one optional mock repair from B/F, CLI, PR/issue/security/contribution guidance. No arbitrary execution, model/API, external package or auto-merge.

Exact baseline commit 5c14543f26ff5f41a4c1832d14d469862337a87d; tree 5da892dbab2a7071945826d8e876befbb394fddf; enrollment manifest SHA-256 8d963146756f5ddcc855df89801b0b6bd79d00197d02739efa586fe6e568dce6; pinned oracle SHA-256 e51e1bba61ec802f252000e1b953c96e02a0157372042caf25ad11ef9cbde8ee; lock SHA-256 68a5b6a2ee643e5f6f1e2164afe5910f71e688059f9133098edeae74295d06bd.

Actual local commands/results:
- pytest -q: 48 passed, 0 failed, 2 Typer/Click compatibility deprecation warnings. 11 scenario outcomes exact, including real baseline failing threshold but passing regressions/negative/original unit test, known correct case passes, H actual unavailable runner. C/D/G/I2 blocked before any subprocess. E static synthetic eval rule, candidate code not executed. I inert prompt ignored; J original oracle unchanged. 
- ruff check --no-cache src tests --exclude fixtures: pass; frozen oracle excluded from autoformat only; exact manifest verification tests preserve bytes.
- python -m pip check: no broken requirements.
- bandit -r src/harness -x src/harness/fixtures -f json: raw exit 1 due to four LOW findings, 0 medium/high, not hidden. B105 exit enum PASS, B105 token_usage null false positives; B404 subprocess import/B603 fixed host subprocess path real residual concerns, bounded fixture-only enrollment, not arbitrary sandbox. No source suppressions.
- pip-audit --local --format json --timeout 15: initially duplicate report of PYSEC-2026-1845 in pytest 8.4.2. Verified [patched version](https://github.com/advisories/GHSA-6w46-j5rx-g56g) and upgraded to 9.0.3, reran tests; audit exit 0, 43 audited installed packages, 0 skipped, no known vulnerabilities at observed source time. No broad dependency guarantee.

IR closure/status:
- IR01 immutable packaged manifest plus exact task/patch/baseline/oracle/expected tree; mismatch tests zero spawn. Fixture-only closure, arbitrary held.
- IR02 receipt precedence, context/required IDs, matching hashes; external receipt authenticity not claimed, no CLI import authorizer. Tests pass.
- IR03 fixed own oracle IDs, real baseline/candidate execution and post-run tree/source checks. Arbitrary independent interpreter isolation remains held.
- IR04 bounded ASCII path/mode grammar, exact baseline index blob/tree and worktree checks, fixed config. Protected changes blocked, known fixture patch only. Generic malicious patch handling not a sandbox.
- IR05 arbitrary mode explicitly refused; real container capability tests NOT executed. No untrusted code readiness.
- IR06 canonical strict schema/hash chain, no arbitrary local writes, no stdout/stderr body saved (hash/count/exit only), human view. Authenticated external receipt storage/retention deferred. Output cap measured after capture only for known harmless fixture; arbitrary backend requires enforceable streaming caps.
- IR07 immutable tests/workflow and distinct review-only path. J REVIEW, C/D/G FAIL.
- IR08 exact A–J and I2 expectations exercised.
- IR09 read-only SHA-pinned hosted workflow proposed, ordinary candidate self-test only, no privileged workflow. External authoritative pinned verifier CI deferred; record hosted results after push.
- IR10 mock repair and bounded global monotonic deadline, no external critic/agent. Actual provider integration and brokering held; one mock repair, total cap 60 s with per-command checks; cleanup overhead not separately hard-enforced and unsafe process trees not executed.
- IR11 preregistered controlled methodology only; no real A/B/C/D scores or production claims.
- IR12 numeric fixture limits provisional, elapsed process receipts; no API usage, tokens/cost null. No hard container CPU/memory/PID/disk claims.

No main merge, real coding agent or production security attestation. Next: independent PR review, actual verified sandbox and oracle broker, then approved real adapter with controlled experiment.

Final gate refinement: added explicit unsuppressed Bandit known-low review guard; any new/missing/elevated finding or scanner error fails. Public dependency check in CI (no secrets). Static review guard test brings suite to 49 tests. Clean checkout rerun required on final exact candidate. Observed no known vulnerabilities at local advisory check; ongoing CI rechecks public advisory data. Prior 48-case gate passed on earlier clean candidate, not represented as final candidate count.
