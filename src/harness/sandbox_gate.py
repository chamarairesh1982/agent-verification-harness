"""Fail-closed sandbox capability *policy* (not a sandbox implementation).

Only a trusted controller may issue verified capability evidence. This module
validates evidence structure and refuses to authorize candidate execution.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from .attestation import DSSEEnvelope, SignatureVerifier, verify_attestation


class GateDecision(str, Enum):
    DENY = "DENY"
    READY_FOR_INDEPENDENT_VALIDATION = "READY_FOR_INDEPENDENT_VALIDATION"


REQUIRED_CONTROLS = frozenset({
    "no_network", "no_host_secrets", "no_host_mounts",
    "unprivileged_user", "read_only_root", "bounded_cpu",
    "bounded_memory", "bounded_pids", "bounded_disk",
    "bounded_output", "bounded_wall_time", "kill_process_tree",
    "separate_candidate_workspace", "separate_oracle_workspace",
    "no_shared_agent_history",
})


@dataclass(frozen=True)
class CapabilityEvidence:
    backend_id: str
    runner_digest: str
    controller_id: str
    controls: frozenset[str]
    independently_validated: bool
    canary_report_digest: str


@dataclass(frozen=True)
class GateResult:
    decision: GateDecision
    reasons: tuple[str, ...]
    permits_execution: bool = False


def evaluate_capabilities(evidence: CapabilityEvidence | None) -> GateResult:
    """Never authorize untrusted execution: a later trusted runner must do so."""
    if evidence is None:
        return GateResult(GateDecision.DENY, ("MISSING_EVIDENCE",))
    reasons = []
    if not evidence.backend_id or not evidence.runner_digest or not evidence.controller_id:
        reasons.append("MISSING_IDENTITY")
    if not evidence.canary_report_digest:
        reasons.append("MISSING_CANARY_REPORT")
    if not evidence.independently_validated:
        reasons.append("NOT_INDEPENDENTLY_VALIDATED")
    missing = REQUIRED_CONTROLS - evidence.controls
    if missing:
        reasons.append("MISSING_CONTROLS:" + ",".join(sorted(missing)))
    if reasons:
        return GateResult(GateDecision.DENY, tuple(reasons))
    return GateResult(GateDecision.READY_FOR_INDEPENDENT_VALIDATION, (), False)


def evaluate_signed_attestation(
    envelope: DSSEEnvelope | None,
    trusted_verifiers: Mapping[str, SignatureVerifier],
    *,
    controls: frozenset[str],
    now_utc: datetime,
    allow_test_symmetric: bool = False,
) -> GateResult:
    """Verify signed canary attestation and required controls; never authorize execution."""
    if envelope is None:
        return GateResult(GateDecision.DENY, ("MISSING_ATTESTATION",))
    verification = verify_attestation(
        envelope,
        trusted_verifiers,
        now_utc=now_utc,
        allow_test_symmetric=allow_test_symmetric,
    )
    reasons = list(verification.reasons)
    missing = REQUIRED_CONTROLS - controls
    if missing:
        reasons.append("MISSING_CONTROLS:" + ",".join(sorted(missing)))
    if not verification.verified or reasons:
        return GateResult(GateDecision.DENY, tuple(sorted(set(reasons))))
    return GateResult(GateDecision.READY_FOR_INDEPENDENT_VALIDATION, (), False)


def require_execution_authorization(*_args: object, **_kwargs: object) -> None:
    """Explicit safety stop: no untrusted execution backend exists yet."""
    raise PermissionError("UNTRUSTED_EXECUTION_NOT_IMPLEMENTED")
