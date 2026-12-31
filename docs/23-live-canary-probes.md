# Phase 5 — opt-in live isolation probes

This is a deliberately narrow **live probe** tool, not a full trusted runner, security attestation or permission to execute untrusted code.

## Usage on a disposable, trusted Docker host

1. Provision a disposable runner and a locally available, independently vetted Python image.
2. Determine the exact local image ID using `docker image inspect`; supply the full `sha256:<64 hex>` image ID.
3. Run `AVH_CANARY_OPT_IN=YES bash scripts/run_docker_canaries.sh sha256:<image-id>`.
4. Treat a nonzero exit as failure. Save runner configuration and logs in a separate trusted evidence store.

The script uses `--pull=never`, a constant Python probe and restrictive Docker flags. It attempts a network connection, a root-filesystem write and a host-sensitive-file read; all three must be denied. It does not accept candidate code or arbitrary commands.

## Limitations

- Network failure can be caused by factors other than container network isolation.
- The host-file probe does not establish the absence of every secret or mount.
- The tool does not validate peer-workspace isolation, timeout enforcement, process cleanup, disk quota, output cap or a trusted signature.
- The local image ID is not a supply-chain attestation.
- Docker is not a strong malicious-code isolation boundary against host kernel compromise.
- The script does not produce a full `CanaryReport` and cannot satisfy the ten-canary gate.
- Do not run this with untrusted image contents or untrusted host context.

## Decision ledger additions

| Decision | Selected | Alternatives considered | Rationale |
|---|---|---|---|
| Initial live probes | Three harmless, opt-in Docker checks | Immediately run arbitrary candidate patches; only simulate results | Produces observable outcomes while keeping candidate execution disabled. |
| Execution image | Pre-existing image addressed by immutable local image ID | Auto-pull mutable `latest`; bake in unverified digest | Avoids silent image changes; operator still must independently vet the image. |
| Trigger | Explicit environment opt-in | Automatic execution on every PR | Prevents untrusted PRs from running containers on shared CI runners. |
| Canary reporting | Plain text, explicitly non-attested | Fake ten-canary report; mark partial coverage as complete | Prevents incomplete probes from being mistaken for trusted security evidence. |
