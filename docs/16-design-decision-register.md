# Design decision register

Date 31 December 2026. Initial architecture decisions are proposals until validation. User requirements (not alternatives): separate public project, no existing repos/schedules, offline MVP, independent test gate, evidence, no automatic merge/publication. Architecture choices below are independently reviewable. Every milestone appends validation/results and rejected choices; no backdating. 

| ID / type | Problem and selected decision | Alternatives | Benefits / drawbacks / rationale | Security / performance / cost / reversibility | Validation state |
|---|---|---|---|---|---|
| ADR-01 architecture | Python local-first CLI | .NET; Harbor-first | Matches testing ecosystem, low setup; dynamic types need strict validation | Language not sandbox; low overhead, no cloud; reversible via adapter | Proposed, competitor analysis |
| ADR-02 implementation | Strict JSON, reject unknown and duplicate fields | YAML; informal prompts; pickle | Stable typed input, one format; less friendly than YAML | No arbitrary YAML eval; bounded parser; $0; add YAML safely later | Proposed |
| ADR-03 implementation | Stdlib bootstrap if pinned dependencies unavailable; add Pydantic/Typer/Pytest once verified | Mandatory dependencies now | Offline reliability, less rich CLI; provisional user preference recorded | Smaller attack surface, no install overhead/cost; reversible | Proposed, verify installed toolchain |
| ADR-04 architecture | Model-independent adapter + deterministic mock | Reimplement coding agent; required commercial model | Reuse external runner, exact controlled test; mock not actual model | No key/secret, no inference fee; later adapter | Proposed |
| ADR-05 architecture | Trusted fixture-only execution if real sandbox unavailable | Run arbitrary patch in temp directory; require Docker even for harmless fixed fixture | Safe bounded progress; actual untrusted execution initially refused | No false sandbox claim, low overhead; container backend later | Proposed, explicit fail-closed test |
| ADR-06 architecture | Separate agent and verifier replay from immutable baseline | Run in mutated agent checkout | Prevent stale/tampered outputs, additional checkout cost | Better isolation; O(patch+baseline), local compute; reversible implementation | Proposed |
| ADR-07 security | Protected files win; immutable existing acceptance oracle | Permit all test edits; reject all changes without review | Detects deletion/weakening, requires legitimate review | No silent bypass, fast byte comparison; manual effort; review workflow extensible | Proposed |
| ADR-08 security | Actual untrusted runtime containment mandatory | Shell/process/AST-only containment | Enforces boundaries in production; platform complexity | No host socket/secrets/network, resource limits; local cost; backend swappable | Proposed, capability validation mandatory |
| ADR-09 policy | Four outcomes with fail/unknown/review precedence | Binary pass/fail; critic overrides | Distinguishes known failure & missing evidence; more states for clients | Fail closed, constant bounded aggregation, no model cost; public API stable | Proposed |
| ADR-10 evidence | Host-owned canonical JSON, Markdown report, content digests | Trust agent text; external database; signed service now | Replayable evidence; local hashes not authenticity | Prevent candidate writes, minimal storage, no backend; optional attestation later | Proposed |
| ADR-11 critic | Advisory independent structured finding, default no paid model | Let reviewer edit patch or decide overall | Independent opinion but no authority over mandatory gates; model may miss issues | No policy mutation, bounded latency/cost; adapter replaceable | Proposed |
| ADR-12 repair | Fresh replay max 0–3 additional attempts (default 1) | Infinite loop; no repair | Predictable time; may stop before solution | No disabling gate, bounded cost, configurable | Proposed |
| ADR-13 eval | Synthetic A–J then fixed paired blinded real tasks | Dynamic leaderboard; one pass demo | Truthful scope, independent labels; human effort required | Lower contamination, cost deferred; expand tasks | Proposed |
| ADR-14 security | Static narrow checks + optional pinned external scanner; unavailable required → unknown | Full security claim from regex; automatic dependency updates | Explicit limits, conservative detection; false positives | No untrusted dependency install, bounded overhead; add scanners later | Proposed |
| ADR-15 data | Local ignored report directory, no DB | SQLite now; cloud storage | Portable, no infra; manual retention | Private logs, simple local I/O/cost; optional index reversible | Proposed |
| ADR-16 CI | Read-only standard public CI, trusted workflow policy and pinned actions | Privileged pull_request_target, self-hosted arbitrary candidate jobs | Independent reproducible check, no secrets; hosted capacity limits | Minimize credential risk; free standard public runners where applicable; provider swap | Proposed |
| ADR-17 governance | Public personal repo; license recommendation MIT or Apache-2.0, confirm selection before license grant | existing unrelated organization; immediate publishing | Keeps projects independent, clean ownership; no license assumed until chosen | No private project data, no hosting/publish; license not casually reversible | Approval/choice required |
| ADR-18 scope | No automatic merge, external package publish or cost | Full autonomous release | Human remains decision maker; added review step | Prevents irreversible release, zero publish cost; user approval required | User requirement |
| ADR-19 research | Harbor/TDFlow as direct precedent, practical policy integration gap not claim of novelty | Reimplement benchmark systems; claim first | Accurate comparison, better reuse; integration later | No unnecessary trusted-code surface/cost; reversible | Primary-source scan complete |
| ADR-20 supply chain | Pin dependency/tool/image version and advisory snapshot | Latest dynamic install | Repeatable, track freshness; maintenance burden | Avoid candidate install outside sandbox; bounded download; update only reviewed | Proposed |

### Implementation review
Independent reviewer must check patch/oracle trust boundaries, arbitrary execution fail-closed, exact policy state handling, non-bypassable evidence completeness, and test design. Record decisions or objections in 17-independent-architecture-review.md. No claim that review completed until actual reviewer findings.

## Independent review decisions adopted for v0.1 candidate (31 December 2026)

All seven IR-ADR-01..07 in the exact independent review are accepted in scope:
- Exact immutable fixture manifest (not scope-only execution or container pretend). Protected original oracle + actual replay. More restrictive but safe bounded starter.
- Individually context-bound gate receipts; authentic known FAIL precedence, then malformed/missing/duplicate/UNKNOWN, REVIEW, PASS. Requires structured evidence, avoids false acceptance.
- Immutable protected tests/workflows versus review-only test proposal. Legitimate proposal not used as authority.
- Fixed A–J/I2 outcomes; F real negative input failure, I inert text never executes, J REVIEW. No broad post-hoc pass criteria.
- Separate contract tests, actual enrolled fixture tests and future arbitrary-host capability tests; no actual malicious arbitrary execution.
- Hosted PR CI as self-test only; authoritative verifier from separately trusted release/runner required for generic candidate evaluation. No privileged workflow, merge or package publish.
- Canonical JSON report body and attempt-chain digest, rendered Markdown; not externally authenticated. Stdout output chosen instead of automatic user path writes; local output choice explicit, no silent artifact directory.
- ADR-21 dependency security: pytest 8.4.2 → 9.0.3 after actual advisory report. [Upstream](https://github.com/advisories/GHSA-6w46-j5rx-g56g) patched version 9.0.3; alternatives suppress/ignore rejected. Compatibility tests and audit rerun, no cost.
- ADR-22 local runtime: one installed fixed Python executable and absolute /usr/bin/git, Git SHA-1 object identity + separate SHA-256 file/patch hashes, no shell. Alternatives unconstrained argv or absolute arbitrary command rejected. Engine execution limited to exact known fixture bytes; no security sandbox claim.
- ADR-23 reporting: direct JSON/Markdown stdout, explicit user redirects, no log content storage by default; hashes/counts/argv/exit/duration only. This avoids secret log files but cannot reproduce redacted stdout bytes from hash alone; full host-owned redacted artifact retention is deferred.
- ADR-24 license: owner choice pending; MIT recommendation only, no grant assumed.

Review table IR-01..12 disposition in progress log. Production backend and independent evaluation pending, not closed by code.
