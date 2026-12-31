# Canary evidence contract and decision log

**Status:** Schema validation and negative unit tests only. No real canary runner, cryptographic signatures, trusted execution attestation, or authorization.

## Contract

Each canary report identifies a run, image and workspace digests and exactly ten named security observations. Every expected and observed result must be `DENIED`, with a zero status for the *reporting check*, not for the attempted prohibited operation. Each observation has an evidence digest. Reports are canonically serialized and hashed after validation. Missing, duplicate, unknown, malformed or inconsistent observations fail closed.

**Crucial limitation:** An agent can fabricate every field, including hashes and successful observations. `accepted=True` only means internal schema consistency; `permits_execution` always remains false. No empirical security claim follows.

## Running design decision ledger

| Decision | Selected | Alternatives considered | Reason and trade-off |
|---|---|---|---|
| Canary report scope | Ten fixed negative-control names | Free-form canary labels; only network check | Fixed coverage makes missing controls fail closed; adding controls requires a versioned contract update. |
| Evidence validation | Pure deterministic validator | Execute Docker in unit tests; trust agent prose | Works in offline CI without host privileges, but does not prove enforcement. |
| Report hashing | Canonical sorted JSON and SHA-256 | Unsorted JSON; opaque random ID | Stable comparison across observation order; hashes do not authenticate origin. |
| Unknown/duplicate controls | Reject entire report | Ignore extras; last-write-wins | Avoids ambiguity and accidental bypass at the cost of strict compatibility. |
| Authorization | Always false | Permit execution after self-reported pass | A self-reported pass is forgeable. Future authorization requires a separate trusted controller. |
| Repository visibility | Public engineering code, private MSc research | Publish all papers and internal work | Keeps reusable engineering work inspectable without exposing private academic materials. |

## Required next stage

Implement an isolated trusted controller that executes harmless real canaries, records observed outcomes, binds reports to runtime identity and verifies provenance independently. Add timeout, output, disk and process cleanup enforcement. Require a documented threat-model review before enabling untrusted patch execution.
