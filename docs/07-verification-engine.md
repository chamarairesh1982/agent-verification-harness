# Verification engine

1. Validate exact trusted task/policy/schema version and baseline identity; reject ambiguous path/mode/unsafe archive entries.
2. Create disposable generation workspace, obtain candidate patch and hash. Do not execute candidate solely because an agent claims it is safe.
3. Inspect changes using a trusted Git diff and exact old/new bytes. No path traversal, symlinks, special files, Git submodules, binary changes outside policy, deleted/weak tests or workflow/policy edits. Compare file list with protected and allowed sets; protected wins. Legitimate test modifications require separate approved review; maintain original acceptance test.
4. Independently reconstruct baseline in clean verification workspace, apply exact accepted candidate patch, confirm reproducibility (patch digest and resulting tree). Agent-produced checkout, test logs and build caches never trusted.
5. Run baseline test sanity (expected failure and unaffected regressions), then candidate tests with fixed argv and trusted config. Distinguish assertion failure vs runner not executable, timeout, collection empty, invalid receipt, skipped mandatory case. Exit success alone not sufficient: expected test cases present and correct minimum count.
6. Run fixed static/security checks and dependency gate. Scanner missing or stale = incomplete if required. For initial synthetic fixture, explicit pattern and known test case coverage only; not full security certification. Suppression directives are findings not trusted exceptions. Do not execute dependency build/install from candidate outside containment.
7. Compare expected evidence schema and artifact hashes. Reject duplicate or missing gate entries. Ensure no candidate-authored metadata can fill trusted result receipt. If replay or runner environment unavailable, INCONCLUSIVE.
8. Aggregate and apply pure deterministic policy; optional critic can flag review but not override security/integrity/test failure. Report all findings including skipped gates and precise reason codes.

## Execution choices
Use argv with shell disabled, bounded timeout, minimal environment, process termination and output limits. Container backend should run as unprivileged user, no network, no socket, no privileged mode, no host secrets, readonly rootfs, read-only source/policy artifacts where appropriate and isolated scratch; enforce CPU/memory/PID/disk. Candidate executes only inside containment; avoid loading candidate Python into trusted verifier or running hidden oracle in attacker-controlled interpreter namespace. In local fixture mode, test runner may run internally known fixture only; residual risk documented, arbitrary candidate requests INCONCLUSIVE.

Test commands, coverage tools, discovery rules and policy are versioned/trusted outside patch. Baseline test suite and selected acceptance checks not silently replaced by candidate additions.
