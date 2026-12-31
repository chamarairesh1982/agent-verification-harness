# Phase 3: restricted container command contract

**Status: restrictive Docker command construction and synthetic negative tests only. Not an implemented secure sandbox.**

The Python module `container_policy.py` builds an argument vector for a digest-pinned image, read-only workspace, no network, no added capabilities, no-new-privileges, unprivileged UID, read-only root, tmpfs and bounded CPU/memory/PIDs. It never launches Docker. It uses a fixed smoke-test entrypoint rather than accepting candidate-controlled commands.

## Important missing controls

- No real sandbox canaries or verified runtime evidence exist yet.
- No timeout supervisor, disk quota, output cap or process-tree termination controller exists yet.
- No independent attestation of actual host/runtime enforcement exists yet.
- A read-only workspace can still disclose files if the caller includes sensitive material.
- Docker flags alone do not protect against host kernel vulnerabilities or all container escapes.
- A pinned image name/digest is not proof of image trust or provenance.

## Next independently verified implementation

Implement a trusted runner and canary suite on an explicitly supported disposable host. Deny host secrets, external network, peer workspace access, privileged operations and resource exhaustion. Record actual observed results, not caller assertions. Do not permit untrusted code until an independent gate validates canary evidence and a human-reviewed security threat model approves the runner.

Run policy unit tests with `PYTHONPATH=src python -m pytest -q tests/test_container_policy.py`.
