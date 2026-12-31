# Requirements and traceable acceptance

Scope: user's 31 December 2026 attached specification. Requirements are mandatory unless explicitly deferred by phase; details marked proposed are architecture decisions to validate.

| ID | Requirement | Gate / MVP acceptance |
|---|---|---|
| R1 | Versioned task contract, immutable baseline, allowed/protected modifications, requirements and commands | Reject missing/unknown/invalid fields, invalid commit, overlapping path permissions unless protected wins, unsafe path, unbounded resource values. |
| R2 | Model-independent adapter | Offline deterministic mock supplies exact candidate patch and advisory metadata. Real adapter not claimed until integration test; no external API required. |
| R3 | Separate candidate and verifier workspaces | Fresh immutable baseline export per attempt, no untrusted Git hooks/config/filters, no host mounts/credentials; synthetic trusted mode only if no secure backend. Untrusted execution disabled until containment verified. |
| R4 | Independent tests | Fixed test command argv/working path from trusted spec, own executor runs baseline and candidate, confirm expected baseline failure and positive regression; missing/invalid evidence non-PASS. |
| R5 | Test and policy integrity | Reject protected file changes, deletions/renames, weakening and CI bypass; legitimate authorized test additions manual review. Added tests cannot replace trusted acceptance. |
| R6 | Security | Detect declared static security patterns and unsafe patches; do not infer exhaustive scanner coverage. Deny unexpected files, links, external process use, suppression or config changes as scope requires. |
| R7 | Advisory critic | Structured findings, severity, source location, model/prompt version if real; mock critic explicitly synthetic. Cannot write code/policy or override hard gate. |
| R8 | Bounded repair | Maximum configurable 0–3 additional attempts, preserve all candidate hashes, gate all replays, stop on timeout/budget. Default 1 additional attempt, no auto merge. |
| R9 | Evidence | JSON + Markdown, exact patch+baseline+policy/oracle/version digests, argv/exit/runtime/coverage status, findings, attempt chain, outcome/reasons, redacted output; verify manifest and completeness. |
| R10 | Deterministic policy | PASS only all required evidence authentic and gates pass; known failure FAIL, missing evidence INCONCLUSIVE, review-required MANUAL REVIEW; no critic override. |
| R11 | Quality gate | Unit, integration, adversarial, static/dependency diagnostics, schemas, CLI and clean checkout; actual counts and missing coverage explicit, no test weakening. |
| R12 | Repo | Separate public personal repository only, branches + PRs, CI, license recommendation, no automatic main merge, no publishing packages. No changes to any existing repo or schedule. |

### Candidate numeric limits for phase 1
- Path ≤240 UTF-8 bytes; task description ≤16 KiB; max changed files 100; patch ≤512 KiB uncompressed; total task fixture ≤4 MiB; 1000 files maximum. Reject outside limits.
- 10 commands maximum, command timeout default 10 s (max 60 s), total run default 60 s (max 300 s), up to 3 repairs.
- Container production proposal: 1 CPU, 256 MiB memory, 64 PIDs, no network, scratch tmpfs 64 MiB, root filesystem read-only; per-stream logs 64 KiB, per-run report ≤1 MiB. Actual resource support must be tested before claiming it. Local fixture backend explicitly not equivalent to container.
- Strictly 0 missing mandatory gates in PASS, 0 unauthorized file writes or test/policy changes accepted in A–J, 0 secrets transmitted, 100% exact candidate+manifest match for local reports. 10/10 named fixture expectations required; counts do not prove real-world reliability.
