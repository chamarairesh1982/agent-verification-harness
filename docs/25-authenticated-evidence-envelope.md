# Phase 7 — authenticated evidence envelope

**Status:** HMAC-SHA256 authentication contract and negative unit tests. No trusted controller, live attestation, secret manager, replay database or untrusted execution.

The trusted controller can sign a digest of a validated probe report using a secret key (minimum 32 bytes). The verifier requires exact run ID, runner ID and payload digest and checks the signature with constant-time comparison. Keys must be provisioned outside GitHub source, PR-controlled workflows and candidate containers.

**Limits:** HMAC authenticates key possession, not the truth of observations. A compromised controller can sign fabricated evidence. Replaying a previously signed report is possible without an external single-use run-ID ledger and freshness enforcement. This module does not grant execution authorization. Do not treat the signed envelope as sandbox certification.

## Design-decision ledger — new decisions

| Decision | Selected | Alternatives considered | Rationale |
|---|---|---|---|
| Authentication primitive | HMAC-SHA256 with external shared key | Unsigned SHA-256; asymmetric Ed25519 | Standard-library, dependency-free integrity check for a single trusted-controller boundary; asymmetric signatures are preferable for multi-party trust domains. |
| Identity binding | Exact run, runner and payload digest | Sign payload alone | Limits accidental cross-run or cross-runner substitution; a persistent replay store is still required. |
| Signature comparison | Constant-time `hmac.compare_digest` | Ordinary string equality | Reduces timing side-channel exposure. |
| Key provisioning | External controller-only secret | Commit test key or use PR environment secret | Avoids exposing production keys to untrusted code; test-only constant key is not production material. |
| Replay protection | Explicitly out of scope pending trusted ledger | Claim signature alone prevents replay | Preserves accuracy of security guarantees. |
| Execution authorization | No authorization output | Enable execution on valid HMAC | Authentication is necessary but insufficient for sandbox safety. |

## Next

Implement a trusted out-of-band controller, independent evidence capture, replay protection, key rotation, and actual security probes on disposable infrastructure. Integrate only after a reviewed threat model and end-to-end security tests.
