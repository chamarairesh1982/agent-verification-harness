"""Strict export envelope and digest replay, no external report approval."""

from typing import Literal
from pydantic import Field
from .core import Strict, Task, Receipt, canonical, sha, decide, manifest, MANIFEST_SHA, CHECKER


class Attempt(Strict):
    schema_version: Literal[1]
    context_sha256: str
    task: Task
    candidate_patch_sha256: str
    previous_attempt_sha256: str | None
    checker: Literal["host-fixture-verifier-v1"]
    execution_mode: Literal["trusted_fixture_only"]
    containment_verified: Literal[False]
    runtime: dict
    receipts: list[Receipt]
    required_gates: list[str]
    commands: list[dict]
    decision: Literal["PASS", "FAIL", "INCONCLUSIVE", "MANUAL REVIEW"]
    reasons: list[str]
    publication: Literal["not_authorized"]
    token_usage: None
    cost: None


class AttemptEnvelope(Strict):
    body: Attempt
    body_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class Run(Strict):
    schema_version: Literal[1]
    initial_fixture: str
    attempts: list[AttemptEnvelope] = Field(min_length=1, max_length=4)
    decision: Literal["PASS", "FAIL", "INCONCLUSIVE", "MANUAL REVIEW"]
    publication: Literal["not_authorized"]


class RunEnvelope(Strict):
    body: Run
    body_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def check_report(raw):
    """Validate own body/hash consistency, not authenticity of imported data."""
    r = RunEnvelope.model_validate(raw)
    if sha(canonical(r.body.model_dump())) != r.body_sha256:
        raise ValueError("RUN_HASH_MISMATCH")
    prev = None
    for a in r.body.attempts:
        b = a.body
        expected_context = sha(
            canonical(
                {
                    "task": b.task.model_dump(),
                    "patch": b.candidate_patch_sha256,
                    "previous": prev,
                    "manifest": MANIFEST_SHA,
                    "checker": CHECKER,
                }
            )
        )
        if b.context_sha256 != expected_context or b.required_gates != manifest()["policy"]["required"]:
            raise ValueError("CONTEXT_OR_POLICY_MISMATCH")
        if b.previous_attempt_sha256 != prev or sha(canonical(b.model_dump())) != a.body_sha256:
            raise ValueError("ATTEMPT_HASH_OR_CHAIN_MISMATCH")
        if (b.decision, b.reasons) != decide(b.receipts, b.context_sha256, b.required_gates):
            raise ValueError("DECISION_MISMATCH")
        prev = a.body_sha256
    if r.body.decision != r.body.attempts[-1].body.decision:
        raise ValueError("FINAL_DECISION_MISMATCH")
    return r


def markdown(raw):
    r = check_report(raw)
    lines = [
        "# Verification report",
        "",
        f"Decision: **{r.body.decision}**",
        "Mode: trusted fixture only; containment not verified. No merge or publication authorized.",
        "",
        f"Report SHA-256: {r.body_sha256}",
    ]
    for i, a in enumerate(r.body.attempts):
        b = a.body
        lines.extend(
            [
                "",
                f"## Attempt {i + 1}: {b.task.fixture_id}",
                f"Patch SHA-256: {b.candidate_patch_sha256}",
                f"Decision: {b.decision}",
                f"Process receipts: {len(b.commands)}",
                "",
                "| Gate | State |",
                "|---|---|",
            ]
        )
        for x in b.receipts:
            # gate identifiers and states are controlled by host.
            lines.append(f"| {x.gate} | {x.state} |")
        lines.append(f"Reasons: {', '.join(b.reasons)}")
    return "\n".join(lines) + "\n"
