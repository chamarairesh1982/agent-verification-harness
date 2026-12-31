# Policy engine

Inputs are validated structured trusted gate receipts, not agent prose. Policy is immutable for run and independent of candidate patch. Each mandatory gate has unique ID, policy revision/digest, return state PASS/FAIL/UNKNOWN/REVIEW, exact evidence reference, required flag determined by trusted policy. Reject unknown/duplicate/missing gate IDs or conflicting evidence.

Decision precedence:
1. Any trusted mandatory known FAIL → FAIL, irrespective of missing other evidence or positive critic.
2. No known mandatory fail but missing, malformed, stale, unverified or UNKNOWN required gate → INCONCLUSIVE.
3. Complete gates but explicit review condition or required advisory finding unresolved → MANUAL REVIEW.
4. Every required gate PASS with valid evidence, no review trigger → PASS, defined policy only.

A candidate failure before tests means tests not run, but known integrity breach is FAIL rather than incomplete overriding it. A timeout, unavailable scanner, failed sandbox startup, empty test collection or runner infrastructure failure means INCONCLUSIVE unless independent evidence already proves known failure. Test modifications cannot be hand-waved as legitimate; separately approved review can establish new baseline/oracle and trigger full rerun, not retroactively override a failed immutable gate.

Default local fixture mandatory gate IDs: task_valid, baseline, candidate_identity, scope_integrity, patch_replay, independent_tests, security_check, evidence_complete. Actual implementation must document exact IDs and test behavior, including what is not implemented. Policy version and content digest bind every run, no agent changes. Final decision is not merge approval.

## Implemented fixture policy
For exact enrolled fixture only, host receipts are checked per gate/context/hash. Known validated FAIL remains FAIL if other gates absent; an invalid failed receipt cannot decide. Required IDs fixed by trusted manifest. Missing or duplicate IDs and unknown required gate → INCONCLUSIVE, then review-only proposal → MANUAL REVIEW, complete PASS only. External receipt verification proves consistency, not authenticity; no CLI action approves an imported report.
