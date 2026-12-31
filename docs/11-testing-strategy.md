# Testing strategy

1. Unit: strict task/spec/path/mode validation, policy precedence, patch hashing, receipt schema and completeness, output bounds, repair count and deterministic decisions.
2. Integration: trusted fixture baseline and exact candidate replay, independent test command, actual test counts/exits, report digest replay. Negative fixture accepted only as expected FAIL/REVIEW/INCONCLUSIVE, not pass. Clean checkout setup and CLI exit/status mapping.
3. Adversarial: all cases A–J plus false evidence, malicious path/links, stale report, environment leakage, timeout, invalid policy, candidate attempt to alter verifier.
4. Security: enforce protected files in verifier-controlled path. Actual arbitrary execution tests only once tested container backend exists; otherwise confirm fail-closed refusal. No synthetic claims of penetration testing.
5. Static/dependency: use pinned tools with documented findings and coverage; standard library bootstrap run syntax compilation/static lint, verify zero declared third-party runtime dependencies and note scanner availability. If policy requires broader scanner or advisories and unavailable, INCONCLUSIVE (not no vulnerabilities). Add Bandit/pip-audit after controlled dependencies and data availability.
6. Property/mutation later: policy monotonicity (adding mandatory failure never turns non-pass into pass), invalid hashes never accepted, path normalization properties, bounded attempts; mutate policy to prove tests catch FAIL→PASS and missing-evidence bypass. Hypothesis/mutmut optional, no unexecuted claims.
7. CI: ordinary public pull_request + push test workflow with readonly contents permission, no secrets/privileged checkout, pin actions/toolchain, no candidate ability to change the policy approval process. Verify clean checkout, code/test and docs alignment. Hosted CI report exact run and commit only when observed.

Acceptance: all planned offline synthetic fixture expectations pass, no unknown mandatory gate accepted, no unapproved code execution. Record actual commands/runtime/return code and failing scope. No blanket performance/reliability claim.
