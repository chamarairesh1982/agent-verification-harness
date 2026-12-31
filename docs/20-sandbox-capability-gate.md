# Phase 2 — sandbox capability gate (design and negative controls)

**Status: policy contract implemented; actual isolation NOT implemented.**

The gate is deliberately inert. It never launches code, shells, containers or agents. It requires declarations for no network, no host secrets or mounts, unprivileged execution, read-only root, CPU/memory/PID/disk/output/time budgets, process-tree cleanup, independent candidate/oracle workspaces and no shared agent history.

## Why this is not proof

An arbitrary caller can fabricate `CapabilityEvidence`, including `independently_validated=True`. A digest without an authenticated identity does not prove that a canary was executed. Even with every declared control present, `permits_execution` remains false. Do not wire this module into a command executor or claim security enforcement.

## Required next implementation

1. Define a narrowly scoped sandbox backend with a pinned runtime, host-supported isolation and no privileged mounts.
2. Build a trusted out-of-sandbox controller that provisions disposable environments and authenticates signed or otherwise trusted attestations.
3. Run harmless negative canaries to test network denial, secret/host file denial, mount denial, cross-workspace denial, resource exhaustion and process-tree cleanup. Record expected and observed outcomes.
4. Include threat-model limitations such as kernel escape, shared runners and compromised host; do not claim stronger isolation than actually tested.
5. Add an independent end-to-end authorization gate that rejects absent, stale, forged, mismatched or failed canary reports.
6. Only after review and passing CI may a separate PR add opt-in untrusted execution. No automatic merge.

## Current automated test scope

`tests/test_sandbox_gate.py` verifies missing capabilities, missing provenance, absent validation and unconditional refusal of execution. These are **synthetic negative controls**, not empirical sandbox escape tests.
