# Agent Verification Harness — project vision

Standalone public-code project, independent of any other repos and employer/academic work. The objective is an independent software-delivery verifier, not another coding model. The developer proposes a patch; independently controlled code regrades its exact bytes against task acceptance, policy, security and integrity evidence; an advisory critic can flag uncertainty but never reverse failed checks. A human reviews any candidate before merge.

## Success
- Offline working example from a clean checkout and synthetic inputs, no paid model.
- Reproducible candidate identity, independent test results, bounded attempts, clear outcomes (PASS, FAIL, INCONCLUSIVE, MANUAL REVIEW).
- All required synthetic adversarial scenarios A–J demonstrated and recorded.
- No arbitrary candidate execution outside tested isolation; no secret-bearing sandbox, automatic merge, package publication or external account access.
- Claims of efficacy only after blinded, independent evaluation; a PASS is satisfaction of a specific versioned policy, not a defect-free warranty.

See requirements, research review, architecture and threat model. Dates, owners, limits and actual test results belong in the progress log; planned functions are not implemented until tested.
