# Phase 6 — live probe output parser

**Status:** Pure parsing and synthetic negative tests. No live Docker run was performed in CI. This parser does not authenticate its input or authorize execution.

The opt-in script emits three `name=true|false` observations and a literal warning trailer. The parser requires all three known probes, each exactly once, all `true`, a successful process exit, and the exact trailer. It rejects extra lines, unknown names, duplicates, non-Boolean values and outputs larger than 4 KiB. It computes an order-independent SHA-256 digest of the parsed observations.

**Security limitation:** An attacker can fabricate successful text. This is a formatting and consistency check, not independent proof of network, filesystem or secret isolation. The current `host_secret_denied` check is a narrow path-specific probe, not a comprehensive secret-access test. The parser's `permits_execution` field is always false.

## Design-decision ledger — new decisions

| Decision | Selected | Alternatives considered | Rationale |
|---|---|---|---|
| Parsing | Strict known-key text format | Free-form agent explanation; permissive parsing | Unknown or missing observations fail closed. |
| Exit status | Require process exit code zero | Accept successful-looking text despite failure | Avoids masking a failed probe process. |
| Output size | 4 KiB hard cap | Unlimited logs | Bounds parser input; full raw logs belong in a separate trusted evidence store. |
| Result digest | Canonical sorted observation list | Raw text hash | Equivalent observations yield identical digests regardless of order. |
| Authorization | Always disabled | Trust three successful observations | Three narrow checks do not establish comprehensive isolation. |
| CI execution | Synthetic tests only | Docker-in-Docker on shared PR runners | Avoids executing untrusted PR-controlled code in privileged CI. |

## Next steps

Introduce an out-of-band trusted runner with authenticated run identity, trusted image provenance, output/time limits, independent observation capture and an audit trail. Extend canaries to process-tree cleanup, resource limits and workspace isolation before considering candidate execution.
